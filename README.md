# 日本の家庭回線ノード・サブスクリプション（VPN Gate）

[VPN Gate](https://www.vpngate.net/) の公開サーバー一覧から、日本の家庭回線らしいノードだけを抽出して、sing-box / mihomo 用の設定を3時間ごとに自動生成します。

## サブスクリプションURL



- sing-box（1.14以降）: `https://raw.githubusercontent.com/mizunoe0909/vpngate-jp-residential/main/output/singbox.json`
- mihomo: `https://raw.githubusercontent.com/mizunoe0909/vpngate-jp-residential/main/output/mihomo.yaml`

## 抽出条件

VPN Gate のAPIには「家庭回線かどうか」の項目がないため、以下の判定を自前で追加しています。

必須条件:

- 国コード JP、学術用ノード（ホスト名 `public-vpn-*`）を除外、IP重複排除
- 日本のISP／ケーブルテレビ系ASNの許可リスト（NTT、KDDI、SoftBank、楽天モバイル、J:COM、BIGLOBE、OPTAGE、QTnet、TOKAI、Enecom、中部テレコミュニケーション、ARTERIA/UCOM、Sony Network Communications、NTT DOCOMO BUSINESS等。性質未確認の AS23630 CAC Inc. は除外）
- ip-api.com の `hosting=false`（データセンター／ホスティング判定の除外）

優先順位:

- `proxy=false` のノードを優先ティアとして上位に置き、不足分を `proxy=true` のISP系ノードで補います。VPN Gateノード自体がproxy判定されることが多く、必須化すると母数が約3割に減るためです（2026-12-13実測: 非学術JP 37件中 `hosting=false` は37件、`proxy=false` は11件）。
- ティア内では VPN Gate の Score 順。上位25ノードまで。

安全策:

- 生成結果が5ノード未満、または検証に失敗した場合は、前回の正常な設定を上書きしません（fail-closed）。
- OpenVPN設定からは server/port/proto、cipher、auth、証明書・鍵のみを抽出します。`up` / `down` / `plugin` 等のスクリプト系ディレクティブは一切引き継ぎません。

## 注意点

- **家庭回線であることは保証できません。** ASNと ip-api の判定値による推定であり、実際の回線種別（家庭／法人／モバイル等）とは異なる場合があります。
- ノードはボランティア提供で、出入りが激しく、速度・安定性は保証されません。`JP-AUTO` の url-test グループで自動切替します。
- 重要なアカウント、パスワード、決済などをこの回線に流さないでください。出口ノードの運営者は通信のメタデータを観測できます。
- mihomo は 1.19.34 未満では OpenVPN ノードが認識されないという先行実装の主張があります（未独立検証）。mihomo を使う場合は新しいバージョンを推奨します。
- sing-box は OpenVPN クライアント対応の 1.14 以降が必要です。

## 構成

- `scripts/generate.py` — 生成スクリプト（Python標準ライブラリのみ）
- `.github/workflows/update.yml` — 3時間ごとの自動生成（`17 */3 * * *`）
- `output/singbox.json` / `output/mihomo.yaml` — 生成物

注意: 公開リポジトリのスケジュールワークフローは、60日間リポジトリ活動がないと自動無効化される場合があります。生成物の鮮度（最終コミット日時）を時々確認してください。
