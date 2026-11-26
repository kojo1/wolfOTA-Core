# wolfOTA-Core 設計メモ

2026-11-26 時点の検討結果。決定事項と未決事項を分けて記す。
English: [design.md](design.md)

## 1. 位置付けと範囲

wolfOTA-Core は、wolfBoot が DICE で導出する IAK (Initial Attestation Key) の
上に、DICE 証明書チェーン (DeviceID / IAK 証明書) と、wolfCert (EST) による
デバイス証明書の発行までを提供する。

- 範囲内: IAK → DeviceID / IAK 証明書 → アテステーション証拠付き CSR →
  EST `/simpleenroll` → デバイス証明書の受け取りと保存。サーバ側は EST の
  発行前フックと証拠の評価の最小限。
- 範囲外: MQTT・ブローカー、マネージャ CLI、FWU / デプロイ、ランタイムの
  リモートアテステーションと隔離、証明書更新 (renew) と登録解除、CA / PKI の
  構築 (テスト用固定 CA を使う)、wolfIP 等のネットワーク基盤 (sim ではソケット
  直結で可)。

全シナリオ版は [kojo1/wolfOTA](https://github.com/kojo1/wolfOTA) に凍結保存し、
将来その運用機能を本リポジトリの上に載る応用として作り直す。

## 2. アテステーションのモデル

### 2.1 導出型 (DICE) を採る理由

アテステーション鍵の作り方には、鍵が状態に依存しない型 (TPM、TF-M の
プロビジョニング済み IAK、wolfTrust) と、鍵を計測値から導出する型 (DICE) が
ある。

| | 固定鍵 (TPM / wolfTrust) | 導出鍵 (DICE / wolfOTA-Core) |
|---|---|---|
| IAK | 生成・保存・固定 | f(UDS, 計測値)。イメージが変われば変わる |
| 計測値 | クレームとして署名 | 鍵自体に織り込まれる |
| 証明書チェーン | 不要 (公開鍵を工場で登録) | 必要 |

正規 OTA 配布系の侵害で「正しく署名された不正ファーム」が配布される脅威
(KA-SAT 型) では、固定鍵型は不正ファームが同じ IAK を使って正常な計測値を
報告できてしまう。導出型では不正イメージは正規の IAK に到達できない。
wolfOTA-Core はこの性質を前提にする。

wolfTrust (wolfSSL の SPM) は TF-M 型の固定 IAK (プロビジョニング状態で
Vault が乱数生成) を採り、wolfBoot からの引き渡し (`WOLFBOOT_SECURE_APP`,
`include/wolfboot/secure_handoff.h`) にも CDI を含まないため、当面は採用しない。
Secure 側実装の将来の差し替え候補として扱う (5 章の境界 API を保てば可能)。

### 2.2 wolfBoot の DICE の実装範囲 (master, 2026-11-25)

`src/dice/dice.c` は v2.10.0 から変更なし。

- `WOLFCRYPT_TZ_PSA` (wolfBoot が Secure 常駐の TEE) でのみ動作。
- PSA Initial Attestation: タグなし COSE_Sign1、ESP256。クレームは nonce、
  UEID、implementation ID (任意)、lifecycle (任意)、SW コンポーネント 2 個
  (wolfboot, boot-image)。
- 鍵の方式: ソフトウェア DICE (`hal_uds_derive_key` → HKDF 連鎖)、
  プロビジョニング済み IAK、ハードウェア DICE (`hal_dice_*` フック。MCXN947 は
  ELS: ROM DICE が keyslot 7 に初期 CDI、wolfBoot が boot-image を混ぜて slot 11)。
- challenge 長は 32 / 48 / 64 バイト。
- **無いもの**: DeviceID / Alias 鍵、X.509、TcbInfo、CSR。次ステージへの
  CDI 受け渡し。製品向け UDS 供給 (MCXN947 ソフトウェア DICE は
  `WOLFBOOT_UDS_UID_FALLBACK_FORTEST` の UUID ハッシュのみ)。

### 2.3 wolfOTA-Core が加えるもの

- layer 0: DeviceID 鍵 = f(UDS, wolfBoot 計測値)。イメージ更新で変わらない。
  DeviceID 証明書 (自己署名、TCG DICE TcbInfo = wolfBoot)。
- layer 1: wolfBoot の IAK に対する IAK 証明書 (DeviceID が発行、
  TcbInfo = boot-image 計測値)。起動時に Secure 側が再発行する。
- 実装は旧 wolfOTA の `sec_dice.c` と wolfBoot パッチ (共通部) を持ち込む。
  DeviceID の導出は UDS に触れるため Secure 側に置くしかない。将来は wolfBoot
  への上流化 (`hal_dice_deviceid_*` フック、`dice.c` の layer 0) を提案する。

## 3. CSR への証拠の格納

[draft-ietf-lamps-csr-attestation](https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/)
(IESG 提出済み) に従う。

```asn1
id-aa-attestation ::= { id-aa 59 }      -- 旧名 id-aa-evidence
AttestationBundle ::= SEQUENCE {
    attestations SEQUENCE SIZE (1..MAX) OF AttestationStatement,  -- { type, stmt }
    certs        SEQUENCE SIZE (1..MAX) OF LimitedCertChoices OPTIONAL }
```

| 要素 | 内容 |
|---|---|
| `attestations[0].type` | PSA トークンを表す OID。ドラフトは形式 OID を定義しない。PoC は UUID 由来の OID (ITU-T X.667) `2.25.37854860928605142238374153493122129871` を使う。登録 OID か CMW への移行は**未決** |
| `attestations[0].stmt` | PSA トークン (COSE_Sign1) を OCTET STRING で包む |
| `certs` | IAK 証明書、DeviceID 証明書 |
| CSR 鍵との結び付け | challenge に CSR 公開鍵のハッシュを入れる (4 章) |

実装: wolfSSL の `wc_MakeCertReq` は任意の CSR 属性を持てない
(challengePassword / unstructuredName のみ。任意拡張は `WOLFSSL_CUSTOM_OID`
で extensionRequest 内)。wolfCert の `WolfCertCertMeta::customize` は
`Cert*` を受け取る。

- 案 B (先行): AttestationBundle を extensionRequest 内の独自拡張として格納。
  wolfSSL 無改造で通しを作る。
- 案 A (並行して上流提案): wolfSSL に CSR 任意属性 API を追加し、標準どおり
  `id-aa-attestation` 属性に格納。

サーバ (Go) は `RawTBSCertificateRequest` を自前で解析し、両案に対応する。

sim の実測: トークン 490B + 証明書 1081B、CSR 全体 1901B。wolfCert の
`wolfcert_csr_build` は出力バッファの見積もり (`der_cap`) にカスタム拡張の
大きさを含めないため、CSR は wolfSSL の `wc_MakeCertReq_ex` /
`wc_SignCert_ex` で直接作る (`device/common/ns/o4d_csr.c`)。EST の送信は
wolfCert (`wolfcert_est_simple_enroll`) を使う。

## 4. 鮮度の保証

[draft-ietf-lamps-attestation-freshness](https://datatracker.ietf.org/doc/draft-ietf-lamps-attestation-freshness/)
(WG 文書 -10、仕様は変わりうる) の EST 拡張に従う。

```
GET /.well-known/est/getnonce
→ 200  Content-Type: application/est-attestation-freshness+json
       Cache-Control: no-store
       { "nonce": "<base64url>", "expiry": 600 }
```

challenge (64 バイト):

```
challenge = nonce(32B) || SHA-256(CSR の SubjectPublicKeyInfo)
```

旧 wolfOTA の SHA-256(nonce || purpose || TLS 鍵ハッシュ) から変更。ハッシュを
挟まないので Verifier はトークン内の値を直接照合できる。purpose は EST の
エンドポイントで区別するため外す。

Verifier (EST 発行前フック) の検査:

1. nonce が自身の発行したもので、期限内かつ未使用
2. 鍵ハッシュが CSR の公開鍵と一致
3. トークン署名を IAK 証明書で検証し、IAK → DeviceID のチェーンを辿る
4. DeviceID が許可リストにある (今回の範囲では固定ファイル)
5. 計測値がリファレンス値と一致 (固定ファイル)

ドラフトは nonce 取得と CSR を同一 TLS セッションまたは Cookie で結び付ける
ことを MUST としている。nonce はサーバ発行の一回限りの値でトークンは IAK
署名なので、横取りされても正しいトークンは作れない。PoC では「期限付き・
一回限りの nonce 表」で済ませ、セッション結び付けは後で足す。未使用 nonce 数に
上限を設けて大量要求による DoS を抑える。

実装: wolfCert に `getnonce` 呼び出しを追加 (`wolfcert_est_get_csr_attrs` と
同形。上流提案候補)。EST サーバ (globalsign/est) に `getnonce` ハンドラと
nonce 表を追加。

## 5. NS / Secure 境界 API

今回の範囲で NS 側が使う Secure 側の機能は、PSA 標準と独自拡張 1 個のみ。

### 5.1 PSA 標準 (wolfBoot `WOLFCRYPT_TZ_PSA` が NSC で提供)

| API | 用途 |
|---|---|
| `psa_initial_attest_get_token` / `_get_token_size` | 証拠 (challenge 64B) |
| `psa_generate_key` / `psa_open_key` | TLS 鍵。persistent, ECC P-256, `SIGN_HASH`, エクスポート不可 |
| `psa_export_public_key` | CSR の SPKI と challenge 用ハッシュ |
| `psa_sign_hash` | CSR の自己署名、TLS CertificateVerify |
| `psa_destroy_key` | 再登録時の破棄 |
| `psa_ps_set` / `_get` / `_get_info` / `_remove` | デバイス証明書の保存 (**当面使わない**: 下記) |

wolfBoot の Protected Storage (`src/arm_tee_psa_ipc.c`) は RAM 上の表
(4 項目 × 512B) で、再起動で消える。デバイス証明書は秘密ではない (使う側が
検証する) ため、当面は NS 側のファイルに置く (`data/device.crt`)。PS の永続化は
wolfBoot への提案事項 (6 章)。

wolfBoot の PSA Crypto 受付 (`arm_tee_psa_ipc.c`) は、NS 側が import /
generate する鍵の lifetime を無条件に VOLATILE に書き換える (v2.10.0、master
とも)。TZ_PSA ビルドには永続鍵の保管 (`src/psa_store.c`、フラッシュの鍵
保管庫) がリンクされているので、`WOLFBOOT_PSA_PERSISTENT_KEYS` で要求どおりの
lifetime を残すパッチを持つ (`device/common/wolfboot/0001-psa-persistent-keys.patch`、
上流提案候補)。

### 5.2 独自拡張

```c
/* DICE certificate chain built by the secure side (DER).
 * which: O4D_CERT_DEVICEID (layer 0, stable across image updates)
 *        O4D_CERT_IAK      (layer 1, reissued at boot when the image changes) */
int o4d_sec_get_dice_cert(int which, uint8_t* buf, size_t max, size_t* len);
```

引数 4 個で NSC のレジスタ渡し上限に収まる。device_id は DeviceID 公開鍵の
ハッシュから NS 側で計算する (境界に含めない)。

### 5.3 旧 wolfOTA からの変更

| 旧 | 新 |
|---|---|
| `o4d_nsc_identity` (構造体で一括) | `o4d_sec_get_dice_cert` × 2、device_id は NS で導出 |
| `o4d_nsc_store_*` slot 1 (TLS 秘密鍵を平文で NS に返す) | 廃止。PSA Crypto の persistent key |
| `o4d_nsc_store_*` slot 2 (証明書) | `psa_ps_*` |
| `o4d_nsc_fwu_*` × 10 | 範囲外 |
| `o4d_sec_start`、スタック計測 | sim のテスト用。境界ではない |

### 5.4 NS 側の流れ

```
psa_generate_key / psa_export_public_key        → TLS 鍵と SPKI
GET /.well-known/est/getnonce                    → nonce
psa_initial_attest_get_token(nonce || H(SPKI))   → トークン
o4d_sec_get_dice_cert(DEVICEID / IAK)            → 証明書チェーン
wolfcert_csr_build (+AttestationBundle, psa_sign_hash で署名)
EST /simpleenroll                                → psa_ps_set(デバイス証明書)
```

wolfCert / wolfSSL からの PSA 鍵利用は、wolfCert の CryptoCb 鍵オフロード
(dev_id + key_id) で ECC 署名を `psa_sign_hash` に回す CryptoCb を 1 つ書く。

## 6. 未決・要確認事項

1. wolfBoot PSA Crypto の persistent key: wolfBoot は NS からの鍵を VOLATILE に
   強制する (5.1)。パッチ 0001 で解除し、sim では電源再投入後も鍵が残ることを
   確認済み (sim の保管は `sim_psa_store.c`)。実機 (`psa_store.c` の鍵保管庫)
   での確認と、パッチの上流提案が残る。
2. 鍵の所在の証明: 標準 API だけでは「計測済み正規イメージのプラットフォームが
   この鍵を要求した」までしか示せず、鍵が Secure 側でエクスポート不可で
   あることは示せない。将来の拡張として、Secure 側が自身の保持鍵に限って
   証拠を作る API (例 `o4d_sec_attest_key`) と、通常トークンと区別できる
   クレームを検討する。
3. PSA トークンの形式 OID: 当面 UUID 由来の OID。登録 OID か CMW か。
4. 案 A (wolfSSL CSR 任意属性 API) の上流提案。
5. wolfCert `getnonce` の上流提案。
6. CA が DeviceID を信頼する根拠 (製造時の台帳登録)。今回は固定許可リスト。
7. MCXN947 でハードウェア DICE (ELS) とソフトウェア DICE のどちらを第一に
   するか。旧 wolfOTA 実機はソフトウェア DICE (`WOLFBOOT_DICE_HW=0`)。
8. wolfBoot の既知バグ: flash が 0 番地から始まると計測で先頭 256B が抜ける
   (dice.c の NULL ポインタ扱い)。上流に報告する。
9. トークン適合性: wolfBoot のトークンは ESP256 / タグなしで厳密な RFC 9783
   ではない。Verifier はこれを受け入れる前提。
10. wolfBoot の Protected Storage が RAM のみ (4 × 512B)。永続化を wolfBoot に
    提案するか、証明書を NS 側に置き続けるか。
11. wolfCert `wolfcert_csr_build` の `der_cap` がカスタム拡張を見積もらない
    (上流報告候補)。

## 7. 進め方

1. sim での通し: `getnonce` → トークン → CSR (案 B) → `/simpleenroll` →
   証明書保存。**完了 (2026-11-26、8 章)**
2. FRDM-MCXN947 への移植。
3. 上流提案 (wolfSSL 案 A、wolfCert `getnonce`、wolfBoot layer 0 と 256B バグ)。

## 8. sim の実装 (2026-11-26)

### 8.1 構成

```
device コンテナ (1 回の実行 = 1 回の電源投入)
  o4d-secure   Secure ワールド役のプロセス。wolfBoot のソースそのもの:
               arm_tee_psa_ipc.c (PSA 受付), dice.c, wolfPSA, wolfCOSE,
               wolfCrypt (wolfBoot の user_settings.h + 証明書生成)
               + wolfOTA-Core の DICE layer 0 (sec_dice.c 等)
               psa_call() を Unix ソケットで受ける (NSC veneer の代役)
  wolfboot.elf wolfBoot sim。o4d を検証して起動 (fexecve)
  o4d          NS アプリ。wolfBoot の PSA クライアント (zephyr/src/
               arm_tee_crypto_api.c, arm_tee_attest_api.c) を無改造で使い、
               psa_call() だけ sim 用 (sim_psa_call.c)
est コンテナ   globalsign/est + getnonce + 証拠評価 (server/verify)
               + テスト CA (初回起動時に生成)
```

NS と Secure は別プロセス・別 wolfCrypt (NS はデバイス SDK の wolfSSL
v5.9.4、Secure は wolfBoot の lib/wolfssl)。NS が Secure 側に触れるのは
`psa_call()` だけで、ビルド時に検査する (`check-boundary`: 使っているのは
`psa_crypto_init`, `psa_generate_key`, `psa_export_public_key`,
`psa_sign_hash`, `psa_destroy_key`, `psa_initial_attest_get_token`,
`o4d_sec_get_dice_cert`)。

「工場」: 初回起動でフラッシュイメージと UDS を書き、DeviceID 証明書と
リファレンス値を `factory` ボリューム (製造記録) に出す。EST サーバはそこを
登録台帳 (許可リスト) とリファレンス値として読む。

### 8.2 使い方

```sh
scripts/build.sh          # 依存取得 (deps/)、コンパイル (build/sim)、イメージ
test/test-enroll.sh       # 通しテスト (毎回ボリュームを作り直す)
```

Docker VM の空きが少ないため、コンパイルはベースイメージ内でリポジトリを
bind mount して行い、成果物だけを小さなイメージに入れる。

### 8.3 テスト結果 (test-enroll.sh、8/8 PASS)

1. 登録済みデバイスの登録: getnonce → トークン → CSR (1901B) →
   `/simpleenroll` → 証明書発行・保存。EST 側で証拠検証 OK
2. 再起動: 保存済み証明書と PSA の永続鍵が一致 (鍵が電源断を越えて残る)
3. 未登録デバイス: `DeviceID is not registered` で拒否
4. 正しく署名されているが未登録のビルド (v2): wolfBoot は署名検証を通して
   起動するが、`image measurement ... (v2) is not a reference value` で拒否
   (KA-SAT 型シナリオ)

nonce の一回限り・期限・未使用数の上限は Go の単体テスト
(`server/est/nonce_test.go`)。

## 参考

- wolfTrust: https://github.com/wolfssl/wolfTrust (`docs/Services.md`,
  `docs/Crypto-Engines.md`, `src/services/native/crypto_native.c`)
- wolfBoot: `docs/DICE.md`, `docs/MCXN947-DICE.md`, `src/dice/dice.c`,
  `include/wolfboot/secure_handoff.h`
- wolfCert: https://github.com/wolfssl/wolfcert (`wolfcert/est.h`, `wolfcert/types.h`)
- draft-ietf-lamps-csr-attestation, draft-ietf-lamps-attestation-freshness
- RFC 9783 (PSA Attestation Token), RFC 9334 (RATS)
