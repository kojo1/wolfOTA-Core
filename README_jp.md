# wolfOTA-Core

wolfOTA-Core は wolfOTA フレームワークの土台です。wolfBoot が DICE で導出する
アテステーション鍵 (IAK) の上に、DICE 証明書チェーンと、アテステーション証拠を
載せた CSR による EST (wolfCert) でのデバイス証明書発行を提供します。

設計の詳細は [docs/design_jp.md](docs/design_jp.md) を参照してください。

```
UDS ──DICE──> DeviceID 鍵 (layer 0) ──発行──> IAK 証明書 (layer 1)
                                              │
wolfBoot: IAK = f(UDS, wolfBoot, イメージ) ──署名──> PSA アテステーショントークン
                                              │
デバイス: CSR + AttestationBundle (トークン, IAK 証明書, DeviceID 証明書)
          ──EST /simpleenroll──> CA が証拠を評価 ──> デバイス証明書
```

## 範囲

範囲内:

- Secure 側で生成する DeviceID (layer 0) 証明書と IAK (layer 1) 証明書
  (TCG DICE TcbInfo 付き)
- CSR へのアテステーション証拠の格納 (draft-ietf-lamps-csr-attestation)
- EST の nonce による鮮度の保証 (draft-ietf-lamps-attestation-freshness)
- wolfCert による EST `/simpleenroll` と、発行された証明書の保存
- サーバ側: 証拠を評価する最小限の発行前フック
- ファームウェアに結び付いたデバイス鍵 (CDI_F1 から導出する Dev_F1) と、
  更新予約中のイメージの鍵の証明書のインストール前の取得
  (`/simplereenroll`)、更新後の初回起動での確定

当面の範囲外: MQTT とブローカー、管理 CLI、ファームウェアの配布とデプロイ、
ランタイムのリモートアテステーションと隔離、失効、期限切れの更新と登録解除、
CA / PKI の構築 (テスト用の固定 CA を使用)、ネットワークスタック
(シミュレータはソケット直結)。

全シナリオ版の PoC は [kojo1/wolfOTA](https://github.com/kojo1/wolfOTA) にあります。

## Secure / 非 Secure の境界

デバイスのアプリケーションが使うのは、wolfBoot (`WOLFCRYPT_TZ_PSA`) が提供する
PSA Certified API と、独自拡張 1 個だけです。

- PSA Initial Attestation: `psa_initial_attest_get_token`, `_get_token_size`
- PSA Protected Storage: `psa_ps_set`, `psa_ps_get`, `psa_ps_remove`
  (デバイス証明書と、更新用に事前発行された証明書)
- `psa_generate_random` (実機: NS 側 DRBG のシード)
- `o4d_sec` (`device/common/include/o4d_sec.h`)。これも `psa_call()` 経由:
  - DICE 証明書 (DeviceID、IAK、更新予約中のイメージの Dev_F1')
  - デバイス鍵 Dev_F1 の公開鍵と署名。Dev_F1 は CDI_F1 から起動のたびに
    導出され、保存もエクスポートもされず、イメージが変わると変わる
    (設計メモ 10.4)
  - 更新予約中のイメージの鍵 Dev_F1' の公開鍵と、その鍵自身の CSR への署名
    だけ (事前発行、設計メモ 10.7)
  - 更新の状態、インストールの予約、確定 (PSA Firmware Update の代わり)

wolfBoot には小さなパッチを当てる (`device/common/wolfboot/`): NS 側からの
永続鍵 (0001)、鍵保管庫での Protected Storage の永続化 (0002)、`o4d_sec`
のための PSA サービス 1 個の追加 (0003)、Secure 側のサイズ型を NS クライアント
の 32 ビットにそろえる (0004、64 ビットのホスト向け)。

## シミュレータ

```sh
scripts/build.sh          # 依存の取得、コンパイル、Docker イメージ
test/test-enroll.sh       # 通しテスト
```

デバイスは Secure ワールド役のプロセス (wolfBoot の PSA サービスと DICE
layer 0) と、wolfBoot sim が起動する NS アプリ (`o4d`) からなり、両者は
`psa_call()` だけでつながります。EST サーバは nonce を配り、CSR の証拠を
評価してから証明書を発行します。テストは、登録済みデバイスの登録、
再起動後の鍵 (同じ Dev_F1 を再導出) と証明書、未登録デバイスの拒否、正しく
署名されているが未登録のファームウェアの拒否に加えて、更新を確かめます:
新しい版の鍵の証明書を旧証明書による `/simplereenroll` で事前発行し、更新後の
初回起動で EST に接続せずに使って確定すること、未登録の版の事前発行の拒否、
事前発行なしで入った未登録の版が確定されず元の版に戻り、元の鍵と証明書が
そのまま使えること。詳細は設計メモの 8 章と 10.9 を参照してください。

## FRDM-MCXN947

```sh
scripts/build.sh                       # EST サーバのイメージ (上と同じ)
docker compose up -d est               # その PKI (初回)
device/hw/frdm-mcxn947/build.sh        # wolfBoot (Secure) + o4d (非 Secure)
test/test-hw-mcxn947.sh                # ボードで通しテスト
```

Secure ワールドでは wolfBoot が PSA サービス、DICE layer 0、`o4d_sec` を
提供し、非 Secure ワールドでは同じアプリがベアメタルで、ボードの Ethernet
上の wolfIP で動きます。EST サーバは sim のコンテナをホストの 9443 番で公開
します。テストはボードのコンソールから DeviceID を登録し、登録前の拒否、
登録、リセット後の鍵と証明書、正しく署名されているが未登録の
ファームウェアの拒否、更新 (v2 の事前発行、インストール後の初回起動での
確定、未登録の v3 の事前発行の拒否) を確かめます。必要なもの: arm-none-eabi-gcc、
MCUXpresso SDK (`MCUXSDK_DIR`)、LinkServer、autotools、pyserial。ボードは
Mac と同じ LAN に接続します。詳細は設計メモの 9 章と 10.9 を参照してください。
DICE は当面ソフトウェア実装です (UDS はデバイス UUID から導出: テスト専用)。

## 関連する標準

wolfOTA-Core が実装または前提とする標準です。「状態」はドラフトの段階を表し、
ドラフトは変わりうるため追従が必要です。

### PSA Certified (Arm)

| 標準 | 使っている箇所 |
|---|---|
| PSA Certified Crypto API | `psa_generate_random` (デバイス鍵は `o4d_sec` 経由、10.9) |
| PSA Certified Attestation API | `psa_initial_attest_get_token`: 証拠の PSA トークン |
| PSA Certified Secure Storage API | `psa_ps_set` / `psa_ps_get`: デバイス証明書の保存 |
| PSA Certified Firmware Framework for M (FF-M) | `psa_call()` によるクライアント API。`o4d_sec` もこれで呼ぶ |

### TCG

| 標準 | 使っている箇所 |
|---|---|
| DICE Layering Architecture | UDS → CDI → layer 0 (DeviceID) / layer 1 (IAK) の層構造 |
| DICE Attestation Architecture | DeviceID / IAK 証明書の TcbInfo 拡張 (`2.23.133.5.4.1`) |
| DICE Certificate Profiles | DeviceID / IAK 証明書の構成 |

### IETF RFC

| RFC | 標準 | 使っている箇所 |
|---|---|---|
| [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334) | RATS Architecture | Attester (デバイス) / Verifier (EST 発行前フック) / リファレンス値の役割分担 |
| [RFC 9783](https://www.rfc-editor.org/rfc/rfc9783) | Arm's PSA Attestation Token | 証拠の形式とクレーム (nonce、UEID、SW コンポーネントの計測値) |
| [RFC 9711](https://www.rfc-editor.org/rfc/rfc9711) | Entity Attestation Token (EAT) | PSA トークンの基礎 (UEID など) |
| [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) | COSE: Structures and Process | トークンの署名 (COSE_Sign1) |
| [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) | Fully-Specified Algorithms for JOSE and COSE | トークンの署名アルゴリズム ESP256 |
| [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) | CBOR | トークンの符号化 |
| [RFC 7030](https://www.rfc-editor.org/rfc/rfc7030) | Enrollment over Secure Transport (EST) | `/simpleenroll` による証明書発行 (wolfCert) |
| [RFC 2986](https://www.rfc-editor.org/rfc/rfc2986) | PKCS #10 (CSR) | 証拠を載せる CSR |
| [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) | X.509 証明書と CRL のプロファイル | DeviceID / IAK / デバイス証明書 |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) | TLS 1.3 | EST の通信 (デバイスは TLS 1.3) |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | HKDF | DICE の鍵導出 (UDS、計測値 → CDI → 鍵) |
| [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) | Base64 (base64url) | getnonce の nonce |

### IETF ドラフト

| ドラフト | 状態 | 使っている箇所 |
|---|---|---|
| [draft-ietf-lamps-csr-attestation](https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/) | IESG 提出済み | CSR の AttestationBundle (トークン、IAK / DeviceID 証明書) |
| [draft-ietf-lamps-attestation-freshness](https://datatracker.ietf.org/doc/draft-ietf-lamps-attestation-freshness/) | WG 文書 | EST の `/getnonce` と challenge の nonce |
| [draft-ietf-rats-msg-wrap](https://datatracker.ietf.org/doc/draft-ietf-rats-msg-wrap/) (CMW) | WG 文書 | 未採用。トークン形式の表し方の候補 (設計メモ 6 章 3) |

### 暗号アルゴリズムとその他

| 標準 | 使っている箇所 |
|---|---|
| FIPS 186-5 (ECDSA)、NIST P-256 | DeviceID / IAK / TLS 鍵、トークンと証明書の署名 |
| FIPS 180-4 (SHA-256 / SHA-384) | challenge の鍵ハッシュ (SHA-256)、wolfBoot の計測値 (SHA-384) |
| ITU-T X.667 (UUID 由来の OID `2.25.…`) | CSR 内の PSA トークンの形式 OID (暫定) |

## ディレクトリ構成

| パス | 内容 |
|---|---|
| `device/common/ns/` | NS 側のアプリ (鍵、nonce、CSR、EST) |
| `device/common/secure/` | Secure 側の追加分 (DICE layer 0、o4d_sec サービス) |
| `device/common/include/` | 境界の独自拡張 (`o4d_sec.h`) |
| `device/common/wolfboot/` | wolfBoot へのパッチ |
| `device/common/wolfip/` | 実機用の wolfIP グルー (DHCP、TCP) とパッチ |
| `device/hw/sim/` | ホスト上のシミュレータ (wolfBoot sim) |
| `device/hw/frdm-mcxn947/` | NXP FRDM-MCXN947 ポート (wolfBoot 設定、ボード、SDK) |
| `server/est/` | 発行前フックと nonce エンドポイントを持つ EST サーバ |
| `server/verify/` | 証拠の評価 |
| `docker/base/` | ビルド用ベースイメージ (デバイス SDK) |
| `scripts/` | 依存の取得とビルド |
| `test/` | テスト |
| `docs/` | 設計メモ |

`deps/` (取得した依存) と `build/` (成果物) はコミットしません。

## グローバル gitignore について

作者のグローバル ignore が `Makefile`、`config.h`、`.gitignore`
(および `server`、`client`、`benchmark`、`spec` という名前のディレクトリ) を除外するため、
`.gitignore` でこれらを再度含めています。`.gitignore` は `git add -f` で追加して
ください。
