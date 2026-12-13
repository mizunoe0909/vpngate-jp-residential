#!/usr/bin/env python3
"""Generate sing-box / mihomo configs for Japanese residential-like VPN Gate nodes.

Own implementation, Python standard library only.

Pipeline:
  1. Fetch the VPN Gate public CSV API.
  2. Keep JP, non-academic (hostname not public-vpn-*), dedupe by IP,
     require a decodable OpenVPN config with ca/cert/key.
  3. Look up ip-api.com batch (hosting/proxy/ASN/org), cached per IP.
  4. Mandatory filter: Japanese ISP/cable ASN allowlist AND hosting=false.
     proxy=false nodes form the priority tier; proxy=true fills the rest.
  5. Sort by VPN Gate score within tier, limit 25.
  6. Emit output/singbox.json and output/mihomo.yaml.
     Fail-closed: fewer than 5 nodes or any validation error exits nonzero
     without touching existing outputs (write to temp files, rename last).

OpenVPN sanitization: only server/port/proto, cipher, auth and the inline
ca/cert/key blocks are extracted. Script directives (up/down/plugin/
script-security/...) are never passed through because nothing else is read.
"""
import base64
import csv
import io
import json
import os
import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

VPNGATE_URL = "https://www.vpngate.net/api/iphone/"
IPAPI_BATCH_URL = "http://ip-api.com/batch?fields=query,as,isp,org,hosting,proxy,countryCode,status"
ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"
CACHE_FILE = Path(os.environ.get("IPAPI_CACHE", ROOT / ".cache" / "ipapi-cache.json"))
CACHE_TTL = 7 * 24 * 3600
LIMIT = 25
MIN_NODES = 5

# Japanese ISP / cable-TV ASNs (well-known). AS23630 CAC Inc. is deliberately
# excluded (nature unverified, 2026-12-13 measurement).
ALLOWED_ASNS = {
    2516,    # KDDI
    2914,    # NTT Communications
    4713,    # NTT OCN
    9605,    # NTT DOCOMO
    17676,   # SoftBank
    17506,   # Rakuten Mobile (verify on first live run)
    17511,   # J:COM / Jupiter Telecommunications
    2527,    # Sony Network Communications (So-net)
    4685,    # ASAHI Net / NTT group ISPs (harmless if unused)
    18126,   # BIGLOBE
    10010,   # TOKAI Communications
    23816,   # QTnet
    17557,   # OPTAGE (eo)
    17552,   # Enecom / Energia Communications
    9608,    # Chubu Telecommunications
    7521,    # ARTERIA Networks (UCOM)
}
# Org/ISP name patterns as a second allowlist leg: ASN numbers for regional
# cable/ISP operators are numerous and change; names from ip-api are stable.
ALLOWED_ORG_PATTERNS = [
    r"\bKDDI\b", r"SoftBank", r"\bNTT\b", r"DOCOMO", r"Rakuten",
    r"JCOM|J:COM|Jupiter", r"BIGLOBE", r"OPTAGE", r"QTnet",
    r"TOKAI", r"Enecom|Energia", r"Chubu Telecommunications",
    r"ARTERIA|UCOM", r"Sony Network", r"So-net", r"Community Network",
    r"cable", r"ケーブル",
]
ALLOWED_ORG_RE = re.compile("|".join(ALLOWED_ORG_PATTERNS), re.IGNORECASE)
EXCLUDED_ASNS = {23630}  # CAC Inc., unverified


def fetch_text(url, timeout=60, retries=3):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vpngate-jp-residential/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except Exception as e:  # VPN Gate sometimes drops connections
            last = e
            time.sleep(5 * (attempt + 1))
    raise last


def parse_vpngate(csv_text):
    rows = []
    for line in csv_text.splitlines():
        if line.startswith("*") or not line.strip():
            continue
        rows.append(line)
    if rows and rows[0].startswith("#"):
        rows[0] = rows[0][1:]
    reader = csv.DictReader(io.StringIO("\n".join(rows)))
    nodes, seen_ip = [], set()
    for r in reader:
        if (r.get("CountryShort") or "").strip() != "JP":
            continue
        host = (r.get("HostName") or "").strip()
        if host.startswith("public-vpn-"):  # academic nodes
            continue
        ip = (r.get("IP") or "").strip()
        if not ip or ip in seen_ip:
            continue
        b64 = (r.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not b64:
            continue
        try:
            ovpn = base64.b64decode(b64).decode("utf-8", "replace")
        except Exception:
            continue
        parsed = parse_ovpn(ovpn)
        if not parsed:
            continue
        seen_ip.add(ip)
        try:
            score = int(r.get("Score") or 0)
        except ValueError:
            score = 0
        nodes.append({"hostname": host, "ip": ip, "score": score, **parsed})
    return nodes


def _inline_block(text, tag):
    m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, re.DOTALL | re.IGNORECASE)
    return m.group(1).strip() if m else None


def parse_ovpn(text):
    """Extract only whitelisted fields; everything else is discarded."""
    ca, cert, key = (_inline_block(text, t) for t in ("ca", "cert", "key"))
    if not (ca and cert and key):
        return None
    server = port = proto = cipher = auth = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        parts = line.split()
        cmd = parts[0].lower()
        if cmd == "remote" and len(parts) >= 3 and server is None:
            server = parts[1]
            try:
                port = int(parts[2])
            except ValueError:
                return None
            if len(parts) >= 4:
                proto = parts[3].lower()
        elif cmd == "proto" and len(parts) >= 2:
            proto = parts[1].lower()
        elif cmd == "cipher" and len(parts) >= 2:
            cipher = parts[1].upper()
        elif cmd == "auth" and len(parts) >= 2:
            auth = parts[1].upper()
        # up/down/plugin/script-security/etc.: ignored by construction.
    if not server or not port:
        return None
    proto = "tcp" if (proto or "").startswith("tcp") else "udp"
    return {"server": server, "port": port, "proto": proto,
            "cipher": cipher or "AES-128-CBC", "auth": auth or "SHA1",
            "ca": ca, "cert": cert, "key": key}


def load_cache():
    try:
        return json.loads(CACHE_FILE.read_text())
    except Exception:
        return {}


def save_cache(cache):
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    CACHE_FILE.write_text(json.dumps(cache))


def ipapi_lookup(ips):
    """Batch lookup with per-IP cache (proxy/hosting are per-IP signals,
    so caching by ASN would be wrong). Respects ip-api free-tier limits:
    batch endpoint, at most 100 queries per request, X-Rl/X-Ttl honoured."""
    cache = load_cache()
    now = time.time()
    result, missing = {}, []
    for ip in ips:
        ent = cache.get(ip)
        if ent and now - ent.get("ts", 0) < CACHE_TTL:
            result[ip] = ent["data"]
        else:
            missing.append(ip)
    for i in range(0, len(missing), 100):
        chunk = missing[i:i + 100]
        body = json.dumps([{"query": ip} for ip in chunk]).encode()
        req = urllib.request.Request(IPAPI_BATCH_URL, data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            rl, ttl = resp.headers.get("X-Rl"), resp.headers.get("X-Ttl")
            data = json.loads(resp.read().decode())
        for ent in data:
            if ent.get("status") == "success":
                result[ent["query"]] = ent
                cache[ent["query"]] = {"ts": now, "data": ent}
        if rl is not None and int(rl) <= 1 and ttl:
            time.sleep(min(int(ttl) + 1, 65))
    save_cache(cache)
    return result


def asn_of(info):
    m = re.match(r"AS(\d+)", info.get("as") or "")
    return int(m.group(1)) if m else None


def is_allowed_isp(info):
    asn = asn_of(info)
    if asn in EXCLUDED_ASNS:
        return False
    if asn in ALLOWED_ASNS:
        return True
    names = f"{info.get('isp') or ''} {info.get('org') or ''} {info.get('as') or ''}"
    return bool(ALLOWED_ORG_RE.search(names))


def select(nodes, infos):
    kept = []
    for n in nodes:
        info = infos.get(n["ip"])
        if not info or info.get("countryCode") != "JP":
            continue
        if info.get("hosting") is not False:
            continue
        if not is_allowed_isp(info):
            continue
        n = {**n, "proxy": bool(info.get("proxy")), "asn": asn_of(info),
             "org": info.get("org") or info.get("isp") or ""}
        kept.append(n)
    kept.sort(key=lambda n: (n["proxy"], -n["score"]))  # proxy=false tier first
    return kept[:LIMIT]


def build_singbox(nodes):
    tags = [f"🇯🇵 JP-{i + 1:02d}" for i in range(len(nodes))]
    endpoints = []
    for tag, n in zip(tags, nodes):
        endpoints.append({
            "type": "openvpn-client",
            "tag": tag,
            "server": n["server"],
            "server_port": n["port"],
            "network": n["proto"],
            "mtu": 1500,
            "tls": {
                "certificate": n["ca"],
                "client_certificate": n["cert"],
                "client_key": n["key"],
            },
            "data_ciphers": [n["cipher"]],
            "data_ciphers_fallback": n["cipher"],
            "auth": n["auth"],
        })
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "local", "tag": "local"},
                {"type": "udp", "tag": "remote-dns", "server": "8.8.8.8", "detour": "PROXY"},
            ],
            "final": "remote-dns",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 2080}],
        "endpoints": endpoints,
        "outbounds": [
            {"type": "selector", "tag": "PROXY",
             "outbounds": ["🇯🇵 JP-AUTO", "🇯🇵 JP", *tags, "direct"],
             "default": "🇯🇵 JP-AUTO"},
            {"type": "urltest", "tag": "🇯🇵 JP-AUTO", "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204",
             "interval": "3m", "tolerance": 50},
            {"type": "selector", "tag": "🇯🇵 JP", "outbounds": tags},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "PROXY", "auto_detect_interface": True},
    }


def _yaml_block(indent, text):
    pad = " " * indent
    return "\n".join(pad + ln for ln in text.strip().splitlines())


def build_mihomo(nodes, generated_at):
    tags = [f"🇯🇵 JP-{i + 1:02d}" for i in range(len(nodes))]
    out = [
        f"# mihomo config generated at {generated_at} UTC",
        "# Source: https://www.vpngate.net/api/iphone/ (JP, ISP-ASN + hosting=false filter)",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "external-controller: 127.0.0.1:9090",
        "profile:",
        "  store-selected: true",
        "",
        "proxies:",
    ]
    for tag, n in zip(tags, nodes):
        out += [
            f'  - name: "{tag}"',
            "    type: openvpn",
            f"    server: {n['server']}",
            f"    port: {n['port']}",
            f"    proto: {n['proto']}",
            f"    udp: {'true' if n['proto'] == 'udp' else 'false'}",
            "    ca: |",
            _yaml_block(6, n["ca"]),
            "    cert: |",
            _yaml_block(6, n["cert"]),
            "    key: |",
            _yaml_block(6, n["key"]),
            f"    cipher: {n['cipher']}",
            f"    auth: {n['auth']}",
        ]
    out += ["", "proxy-groups:",
            "  - name: PROXY",
            "    type: select",
            "    proxies:",
            '      - "🇯🇵 JP-AUTO"',
            '      - "🇯🇵 JP"',
            "      - DIRECT",
            '  - name: "🇯🇵 JP-AUTO"',
            "    type: url-test",
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 180",
            "    tolerance: 50",
            "    proxies:"]
    out += [f'      - "{t}"' for t in tags]
    out += ['  - name: "🇯🇵 JP"',
            "    type: select",
            "    proxies:"]
    out += [f'      - "{t}"' for t in tags]
    out += ["", "rules:", "  - MATCH,PROXY", ""]
    return "\n".join(out)


def validate(singbox_obj, mihomo_text, count):
    assert count >= MIN_NODES, f"only {count} nodes (< {MIN_NODES})"
    eps = singbox_obj["endpoints"]
    assert len(eps) == count
    for e in eps:
        assert e["type"] == "openvpn-client" and e["server"] and e["server_port"]
        assert "BEGIN CERTIFICATE" in e["tls"]["certificate"]
        assert "PRIVATE KEY" in e["tls"]["client_key"]
    json.dumps(singbox_obj)  # serializable / strict JSON
    assert mihomo_text.count("type: openvpn") == count
    assert "JP-AUTO" in mihomo_text
    for bad in ("\n    up:", "\n    down:", "script-security"):
        assert bad not in mihomo_text


def main():
    csv_path = os.environ.get("VPNGATE_CSV_FILE")  # fixture override for tests
    csv_text = Path(csv_path).read_text() if csv_path else fetch_text(VPNGATE_URL)
    nodes = parse_vpngate(csv_text)
    print(f"JP non-academic candidates: {len(nodes)}")
    infos = ipapi_lookup([n["ip"] for n in nodes])
    selected = select(nodes, infos)
    print(f"selected: {len(selected)} "
          f"(proxy=false: {sum(1 for n in selected if not n['proxy'])})")
    for n in selected:
        print(f"  {n['ip']} AS{n['asn']} {n['org']} proxy={n['proxy']} score={n['score']}")
    if len(selected) < MIN_NODES:
        print("FAIL-CLOSED: too few nodes, outputs untouched", file=sys.stderr)
        return 1
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    singbox = build_singbox(selected)
    mihomo = build_mihomo(selected, generated_at)
    validate(singbox, mihomo, len(selected))
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    tmp_s, tmp_m = OUTPUT_DIR / ".singbox.json.tmp", OUTPUT_DIR / ".mihomo.yaml.tmp"
    tmp_s.write_text(json.dumps(singbox, ensure_ascii=False, indent=2) + "\n")
    tmp_m.write_text(mihomo)
    json.loads(tmp_s.read_text())  # re-parse before publishing
    tmp_s.replace(OUTPUT_DIR / "singbox.json")
    tmp_m.replace(OUTPUT_DIR / "mihomo.yaml")
    print("wrote output/singbox.json and output/mihomo.yaml")
    return 0


if __name__ == "__main__":
    sys.exit(main())
