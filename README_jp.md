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

当面の範囲外: MQTT とブローカー、管理 CLI、ファームウェア更新とデプロイ、
ランタイムのリモートアテステーションと隔離、証明書の更新と登録解除、
CA / PKI の構築 (テスト用の固定 CA を使用)、ネットワークスタック
(シミュレータはソケット直結)。

全シナリオ版の PoC は [kojo1/wolfOTA](https://github.com/kojo1/wolfOTA) にあります。

## Secure / 非 Secure の境界

デバイスのアプリケーションが使うのは、wolfBoot (`WOLFCRYPT_TZ_PSA`) が提供する
PSA Certified API と、独自拡張 1 個だけです。

- PSA Initial Attestation: `psa_initial_attest_get_token`, `_get_token_size`
- PSA Crypto: `psa_generate_key`, `psa_open_key`, `psa_export_public_key`,
  `psa_sign_hash`, `psa_destroy_key` (TLS 鍵は Secure 側から出ない)
- PSA Protected Storage: `psa_ps_set`, `_get`, `_get_info`, `_remove`
- `o4d_sec_get_dice_cert(which, buf, max, len)`: DeviceID 証明書または IAK 証明書

## ディレクトリ構成

| パス | 内容 |
|---|---|
| `device/common/` | 全ターゲット共通のデバイス側コード |
| `device/hw/sim/` | ホスト上のシミュレータ (wolfBoot sim) |
| `device/hw/frdm-mcxn947/` | NXP FRDM-MCXN947 ポート |
| `server/est/` | 発行前フックと nonce エンドポイントを持つ EST サーバ |
| `server/verify/` | 証拠の評価 |
| `test/` | テスト |
| `docs/` | 設計メモ |

## グローバル gitignore について

作者のグローバル ignore が `Makefile`、`config.h`、`.gitignore`
(および `server`、`client`、`benchmark`、`spec` という名前のディレクトリ) を除外するため、
`.gitignore` でこれらを再度含めています。`.gitignore` は `git add -f` で追加して
ください。
