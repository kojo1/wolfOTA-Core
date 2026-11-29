# wolfOTA-Core 設計メモ

2026-11-30 時点の検討結果。決定事項と未決事項を分けて記す。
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
- 2 つの証明書チェーンの関係とデバイス鍵の扱いは 10 章。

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
| `psa_ps_set` / `_get` | デバイス証明書 (DER) の保存 (uid `0x4F340001`) |
| `psa_generate_random` | 実機のみ: NS 側 wolfSSL の DRBG のシード |

wolfBoot の Protected Storage (`src/arm_tee_psa_ipc.c`) は RAM 上の表
(4 項目 × 512B) だけで、再起動で消える。`WOLFBOOT_PSA_PS_PERSISTENT` で各
オブジェクトを永続鍵と同じ保管庫 (`src/psa_store.c`、フラッシュの鍵保管庫)
にも書き、初回参照時に読み戻すパッチを持つ (`0002-psa-persistent-storage.patch`、
RAM の表はキャッシュになる)。これで証明書も境界の内側 (Secure 側) に残り、NS
側はフラッシュに書けなくてよい。`WOLFBOOT_PS_MAX_DATA` は 1024 にする
(証明書は約 450B)。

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

NS 側は `psa_call(O4D_SEC_HANDLE=0x40, O4D_SEC_GET_DICE_CERT, ...)` で呼ぶ
(`o4d_sec_client.c`)。Secure 側は wolfBoot の PSA 受付に 1 サービスを足す
パッチ (`0003-psa-extra-service.patch`: `WOLFBOOT_PSA_EXTRA_SERVICE` /
`_HANDLE`) で `sec_service_call()` に届く。NSC veneer を新設しないので、
wolfBoot の記述子コピーと NS アドレス検査をそのまま通る。device_id は
DeviceID 公開鍵のハッシュから NS 側で計算する (境界に含めない)。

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
   強制する (5.1)。パッチ 0001 で解除し、sim と実機 (`psa_store.c` の鍵保管庫)
   で電源再投入後も鍵が残ることを確認済み。パッチの上流提案が残る。
2. 鍵の所在の証明: 標準 API だけでは「計測済み正規イメージのプラットフォームが
   この鍵を要求した」までしか示せず、鍵が Secure 側でエクスポート不可で
   あることは示せない。将来の拡張として、Secure 側が自身の保持鍵に限って
   証拠を作る API (例 `o4d_sec_attest_key`) と、通常トークンと区別できる
   クレームを検討する。
3. PSA トークンの形式 OID: 当面 UUID 由来の OID。登録 OID か CMW か。
4. 案 A (wolfSSL CSR 任意属性 API) の上流提案。
5. wolfCert `getnonce` の上流提案。
6. CA が DeviceID を信頼する根拠 (製造時の台帳登録)。今回は固定許可リスト。
7. MCXN947 のハードウェア DICE (ELS)。実機ポートはまずソフトウェア DICE
   (`WOLFBOOT_DICE_HW=0`、UDS はデバイス UUID から導出: テスト専用) で動かした
   (9 章)。ELS 版が次の段階。
8. wolfBoot の既知バグ: flash が 0 番地から始まると計測で先頭 256B が抜ける
   (dice.c の NULL ポインタ扱い)。上流に報告する。
9. トークン適合性: wolfBoot のトークンは ESP256 / タグなしで厳密な RFC 9783
   ではない。Verifier はこれを受け入れる前提。
10. wolfBoot の Protected Storage が RAM のみ (4 × 512B)。パッチ 0002 で
    鍵保管庫に永続化し、証明書は PS に置く (5.1)。上流提案が残る。
11. wolfCert `wolfcert_csr_build` の `der_cap` がカスタム拡張を見積もらない
    (上流報告候補)。
12. wolfBoot の PSA 受付の型: Secure 側は `rot_size_t` を `size_t`、PS
    GET_INFO を `size_t` の構造体で扱い、NS クライアントは 32 ビット。
    Cortex-M では一致するが 64 ビットの sim では `psa_ps_get` が失敗する。
    パッチ 0004 で Secure 側をクライアントの型にそろえた (上流提案候補)。
13. 鍵保管庫の位置: wolfBoot は自身を flash [0, BOOT) として計測し、DeviceID
    はその計測値から導出される。wolfBoot の MCXN947 例は鍵保管庫をこの範囲内
    (0x30000) に置くため、鍵や証明書を書くと計測値 (= DeviceID) が変わる。
    実機ポートでは保管庫を区画の後ろ (0x1E2000) に移した。wolfBoot 側で計測
    範囲から保管庫を除くべきかは上流と相談する。
14. MCXN947 のソフトウェア DICE ではトークンに lifecycle クレームが入らない:
    `hal_attestation_get_lifecycle()` が `WOLFBOOT_DICE_HW` のブロック内にあり、
    弱い既定 (-1) が使われる。Verifier は今は lifecycle を見ていない。
15. デバイス鍵の境界 (10.4): Secure 側が置く固定 key id の PSA 鍵にできるか
    (wolfPSA に組み込み鍵の仕組みがあるか)、`o4d_sec` の拡張にするか。
    **`o4d_sec` の拡張にした (10.9)。**
16. nonce と TLS セッションの結び付け: draft-ietf-lamps-attestation-freshness
    が MUST とする。現状は期限付き・一回限りの nonce 表のみ (4 章)。
17. CDI_F0 の共有: wolfBoot は CDI を次段に渡さないため、DeviceID 用の CDI
    を wolfOTA-Core が別の式で計算している (wolfBoot の `WOLFBOOT-CDI-0` とは
    別の値)。ELS では slot 7 を共有して解消する。
18. TCG DICE Certificate Profiles への適合: TcbInfo 拡張の critical フラグ
    (現状 non-critical)、subject serialNumber (現状は CN に公開鍵ハッシュ由来
    の `dev-…`)、DeviceID 証明書の発行者 (自己署名 + 登録か製造者 CA か)、
    ECA の拡張鍵用途。条文と突き合わせて確認する。

## 7. 進め方

Step 1 (現状、登録時のみ・方式 4、デバイス鍵は RNG の PSA 永続鍵):
1. sim での通し: `getnonce` → トークン → CSR (案 B) → `/simpleenroll` →
   証明書保存。**完了 (2026-11-26、8 章)**
2. FRDM-MCXN947 への移植 (ソフトウェア DICE)。**完了 (2026-11-26、9 章)**

その先 (10.5):
3. Step 2: デバイス鍵 Dev_F1 を CDI_F1 から導出。**完了 (2026-11-30、sim と
   MCXN947、10.9)**
4. Step 3: 更新の運用。F1 更新と証明書更新の同期は事前発行を本命とする (10.7)。
   **事前発行 (方式 A) と後退時の再登録 (方式 B) を実装 (2026-11-30、10.9)**。
   失効と運用方針は残る。
5. MCXN947 のハードウェア DICE (ELS)。
6. 上流提案 (wolfSSL 案 A、wolfCert `getnonce`、wolfBoot layer 0 と 256B バグ)。
7. 中長期: Attested TLS (IETF SEAT) を wolfSSL で試す (10.3)。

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
               arm_tee_crypto_api.c, arm_tee_attest_api.c, arm_tee_ps_api.c)
               を無改造で使い、psa_call() だけ sim 用 (sim_psa_call.c)。
               TCP はホストのソケット (sim_platform.c の o4d_io)
est コンテナ   globalsign/est + getnonce + 証拠評価 (server/verify)
               + テスト CA (初回起動時に生成)
```

NS と Secure は別プロセス・別 wolfCrypt (NS はデバイス SDK の wolfSSL
v5.9.4、Secure は wolfBoot の lib/wolfssl)。NS が Secure 側に触れるのは
`psa_call()` だけで、ビルド時に検査する (`check-boundary`: 使っているのは
`psa_crypto_init`, `psa_generate_key`, `psa_export_public_key`,
`psa_sign_hash`, `psa_destroy_key`, `psa_initial_attest_get_token`,
`psa_ps_get`, `psa_ps_set`, `o4d_sec_get_dice_cert`)。

アプリ本体 (`device/common/ns`) はプラットフォームに依存しない。ターゲットが
用意するのは `main()` (→ `o4d_run()`)、トラストアンカー
(`o4d_platform_trust`)、ブロッキングの TCP クライアント (`o4d_io_*`) だけ
で、`o4d_transport.c` がこれを wolfCert の transport と wolfSSL の I/O
コールバックにする。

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
2. 再起動: PS に保存した証明書と PSA の永続鍵が一致 (どちらも Secure 側で
   電源断を越えて残る)
3. 未登録デバイス: `DeviceID is not registered` で拒否
4. 正しく署名されているが未登録のビルド (v2): wolfBoot は署名検証を通して
   起動するが、`image measurement ... (v2) is not a reference value` で拒否
   (KA-SAT 型シナリオ)

nonce の一回限り・期限・未使用数の上限は Go の単体テスト
(`server/est/nonce_test.go`)。

## 9. FRDM-MCXN947 への移植 (2026-11-26)

### 9.1 構成

```
Secure  wolfBoot v2.10.0 (mcxn, WOLFCRYPT_TZ_PSA, ECC384/SHA384)
        + パッチ 0001-0004 (common) と board 0001 (NS RAM の終端)
        + DICE layer 0 と o4d_sec (o4d-secure.mk: wolfBoot の make に
          -f で足し、wolfBoot の最終 CFLAGS で build/mcxn/secure-obj に作る)
        ソフトウェア DICE、UDS はデバイス UUID から (テスト専用)
NS      o4d (bare metal、newlib): device/common/ns の同じアプリ
        + wolfBoot の PSA クライアントと NSC import ライブラリ
        + wolfIP v1.1.0 (device/common/wolfip、旧 wolfOTA のグルー) on ENET
        + wolfSSL v5.9.4 / wolfCert (sdk.sh で Cortex-M33 向けにビルド)
        o4d_io は wolfIP をポーリングして待つ (io_wolfip.c)
```

フラッシュ配置 (2MB):

| 番地 | 内容 | |
|---|---|---|
| 0x000000 | wolfBoot + wolfCrypt + PSA + DICE layer 0 | Secure、計測範囲 |
| 0x058000 | NSC veneer | 計測範囲 |
| 0x060000 | BOOT 区画 (o4d、768KB) | NS |
| 0x120000 | UPDATE 区画 (768KB) | Secure |
| 0x1E0000 | SWAP | Secure |
| 0x1E2000 | 鍵保管庫 (PSA 永続鍵、Protected Storage) | Secure、計測範囲外 (6 章 13) |

NS RAM は 0x20020000-0x2004DFFF (184KB、ENET DMA が届く範囲)。o4d は
text 251KB、bss 59KB。Secure 側は text 198KB。

EST サーバは sim と同じコンテナを、ホストの 9443 番で公開する (`compose.yml`。
8443 は旧 wolfOTA と重なりうる)。ボードは名前を LAN の DNS で引けないので、
`est.wolfota.test` をビルド時の表で Mac のアドレスに向ける。TLS はサーバ証明書の
名前を検査する。トラストアンカーは実行中の EST サーバの CA を焼き込む
(sim のテストは `down -v` で CA を作り直すので、そのあとはボードを再ビルド)。

製造記録: ボードは DeviceID 証明書をコンソールに出す (`O4D_PRINT_DEVICEID`)。
テストはそれを取り込み `factory/devices/frdm-mcxn947.der` に登録する。
リファレンス値は `refvals.py` がビルドから計算し
`factory/refvals-frdm-mcxn947.json` に置く (EST サーバは `refvals*.json` を
まとめて読む)。

### 9.2 使い方

```sh
scripts/build.sh                       # sim と EST サーバのイメージ
docker compose up -d est               # EST の PKI (初回)
device/hw/frdm-mcxn947/build.sh        # wolfBoot + o4d、factory.bin
test/test-hw-mcxn947.sh                # ボードで通しテスト (MCU-Link)
```

前提: arm-none-eabi-gcc、MCUXpresso SDK (`MCUXSDK_DIR`)、LinkServer、
autotools、pyserial。ボードの Ethernet は Mac と同じ LAN (DHCP)。

### 9.3 テスト結果 (test-hw-mcxn947.sh、9/9 PASS)

1. 工場出荷状態、未登録: `DeviceID is not registered` で拒否。コンソールに
   DeviceID 証明書
2. 製造記録に登録: getnonce → トークン → CSR → `/simpleenroll` → 証明書を
   PS に保存。EST 側で証拠検証 OK (DeviceID、wolfBoot と v1 の計測値)
3. 再起動: PS の証明書と PSA の永続鍵が一致 (鍵保管庫で電源断を越える)
4. 同じデバイスに正しく署名された未登録ビルド (v2): wolfBoot は起動するが
   `image measurement ... (v2) is not a reference value` で拒否

実機の wolfBoot 計測値は `refvals.py` の計算 (先頭 256B 抜けを再現) と一致した。

## 10. デバイス鍵とファームウェア状態の結び付け (2026-11-28)

DICE 証明書とデバイス証明書の関係、発行後のファームウェア変化への対応を
検討した結果。図は説明資料 (Attestation 資料 p.21「Firmware チェーンと証明書」、
p.22「Firmware チェーンとデバイス証明書」) に対応する。

### 10.1 2 つの証明書チェーン

```
UDS ─┬─ CDI_F0 = KDF(UDS, H(F0)) ─ AK_F0 (DeviceID) ── Cert_F0 (自己署名, TcbInfo H(F0))
     │                                  │ 署名
     │                                  ▼
     └─ CDI_F1 = KDF(CDI_F0, H(F1)) ─ AK_F1 (IAK) ──── Cert_F1 (TcbInfo H(F1), version, SVN)
                                     │                   │ 署名
                                     │                   ▼
                                     │       EAT: nonce || H(Dev Pub), UEID, meas_F0, F1
                                     └─ Dev Key ─ CSR (Dev Pub, AttestationBundle, Dev Key で自己署名)
                                                    │ Verifier 合格
                                                    ▼
                                         製品 CA ── デバイス証明書 (Dev Pub, Subject = DeviceID)
```

| | DICE チェーン (Cert_F0 → Cert_F1 → EAT) | デバイス証明書 |
|---|---|---|
| 信頼の起点 | チップ (UDS、ROM) と wolfBoot。製造時の DeviceID 公開鍵の登録で結ぶ | 製品 CA |
| 表すもの | 証拠: どのデバイスで、いま何が動いているか | 運用上の ID: この鍵はこのデバイスのもの |
| 検証する側 | Verifier のみ (登録情報とリファレンス値が要る) | 接続先 (CA 証明書だけで足りる) |
| 寿命 | 一回限り (nonce) | 有効期限まで |

- DeviceID / IAK を値ではなく証明書にする理由: IAK は f(UDS, 計測値) で
  更新ごとに変わり、UDS を持たないサーバは事前に知り得ない。変わらない
  DeviceID が新しい IAK を署名で保証すれば、登録は DeviceID の 1 回で済む。
  また公開鍵を値で添えるだけでは、攻撃者が自作の鍵で署名したトークンと
  区別できない。TcbInfo は Secure 側の計測値を DeviceID の署名付きで述べる
  もので、NS 側が書き換えられない。
- DeviceID 証明書の自己署名は鍵の所持しか示さない。信頼の根拠は製造時登録
  (公開鍵で照合、`LoadRegistry`)。製造者 CA が DeviceID 証明書を発行する
  形 (IEEE 802.1AR の IDevID) も取りうる。
- IAK 証明書は Attestation PubKey を主体とし、DeviceID の秘密鍵が署名する。
  IAK の秘密鍵はトークンへの署名にだけ使う。
- Verifier の手順: (1) Cert_F0 の公開鍵が登録済み (2) Cert_F1 を PubKey_F0
  で検証 (3) EAT を PubKey_F1 で検証 (4) nonce が自身の発行で期限内・未使用、
  H(CSR 公開鍵) が一致、meas_F0 / F1 が Cert_F0 / F1 の TcbInfo と一致し
  リファレンス値にある (5) CA が発行。
- 役割の分担: 偽物の排除は署名チェーン (秘密鍵が Secure 側から出ない)、
  古い証拠の再送の排除は nonce (TLS のクライアント認証のチャレンジと同じ
  役割)、証拠の付け替えの排除は鍵ハッシュ。nonce を横取りしてもトークンは
  作れず、起きうるのは妨害 (DoS) だけ。
- デバイス証明書は Verifier の判定を標準の X.509 に翻訳したもの (RATS の
  Background-Check で検証し、以降は Passport として示す)。CSR の CN は
  DeviceID と照合され、ID も引き継がれる。
- 運用中の発行 (EST) を使う理由: 製造時に一度だけ発行し更新しないなら、
  工場での発行 (IDevID) で足りる。運用中の発行が要るのは、製造者と運用者の
  CA が違う (LDevID、BRSKI RFC 8995)、鍵漏えい・CA 切替・PQC 移行で更新が
  避けられない、工場に CA を置かずに済む (公開鍵の記録だけ)、出荷から運用
  開始までの変化を確かめたい、のいずれか。

### 10.2 問題: 発行後のファームウェア変化

現状のデバイス鍵 (CSR の鍵、TLS 鍵) は PSA の永続鍵で、計測値と無関係に
鍵保管庫に残る。`enrolled()` は証明書と鍵の一致しか見ない。このため:

- デバイス証明書は発行時点のスナップショット。発行後に F1 が不正に更新
  されても、同じ鍵と証明書を使い続けられる (PSA の鍵は NS 側で動くコード
  なら誰でも署名に使える)。
- 「更新したらデバイスが再登録する」は正規ファームウェアの自発的な動作に
  頼るので、不正な更新には効かない。

発行時の判断としては現状でも十分 (EAT の鍵ハッシュと正規 F1 の計測値で、
鍵が Secure 側の PSA 鍵であることが間接的に保証される)。足りないのは発行後。

### 10.3 選択肢と業界・標準の動向

| 方式 | 例 | wolfOTA-Core との対応 |
|---|---|---|
| 1. 状態に結び付いた鍵 (DICE Alias) を認証に使う。証明書はデバイス内の ECA (下の層) が発行 | TCG DICE Certificate Profiles (LDevID / Alias に clientAuth 可、ECA プロファイル。v1.1 2025-04、v1.2 RC 2026-07)、Caliptra (FMC / RT Alias)、OpenBMC / SPDM | ECA = AK_F0。更新は簡単だが、ファームウェアの正当性の判断が CA から全接続先に移る |
| 2. 永続鍵 + 短い有効期限の証明書を定期的に再発行 | Android Remote Key Provisioning (約 2 か月で更新)、Web PKI の短期化 | 現実装 + 期限前の再発行 (`/simplereenroll`) |
| 3. 接続ごとのアテステーション (Attested TLS) | IETF SEAT WG ((D)TLS 1.3 の拡張 / Exporter、Exported Authenticators。鍵スケジュールは変えない) | 将来。wolfSSL で実装しうる。接続先に Verifier 機能が要る |
| 4. 登録時のみ | draft-ietf-lamps-csr-attestation、Matter (DAC → NOC) | **現実装** |

- EAT が示すのは起動時の計測値で、計測値が変わるのは再起動 (更新を含む)
  のときだけ。検証頻度の目安は「起動ごとに一度は検証されている」こと。
  定期検証は、Verifier から見えない再起動を取りこぼさないため。起動後の
  乗っ取りはどの方式でも見えない。
- 検証結果がアクセス可否に効く必要がある。短期証明書はこれを自動で強制し、
  長期証明書 + 遠隔アテステーションでは失効か接続先の判定が別に要る。

### 10.4 決定: デバイス鍵を CDI_F1 から導出する

```
Dev_F1 = KDF(CDI_F1, "dev_F1")      AK_F1 (IAK) とは用途で分ける
```

- 起動ごとに導出し、保存しない (保存すると永続鍵と同じになる)。F1 が
  変わると鍵が変わり、古いデバイス証明書は対応する秘密鍵を失って使えなく
  なる。「更新したら再発行」がデバイス任せでなく仕組みで強制される。
- IAK をそのまま TLS に使わない: 接続先が選んだデータに IAK で署名すると
  トークンと区別できない署名を作らされうる (プロトコル間の混同)。PSA の
  Attestation API もトークン生成しか出さない。
- 証明書は従来どおり EST の製品 CA が Verifier 合格後に発行する (方式 1 の
  鍵 + 方式 4 の発行)。接続先は CA だけを信頼すればよい。この組み合わせを
  一つの方式として定めた標準は見当たらないが、部品 (csr-attestation、TCG
  の LDevID / Alias の clientAuth) は標準の範囲内。
- AK_F0 (DeviceID) は引き続き必要: 唯一の変わらない鍵として信頼の起点、
  次の層の鍵の証明、更新をまたぐ ID、層ごとの回復を担う。wolfBoot (F0) を
  更新すると DeviceID が変わり再登録になるので、F0 は小さく保つ。
- 代償: 正規の更新のたびに再発行が要る (更新直後はデバイス証明書が使えない。
  EST はサーバ認証の TLS で届く)。wolfBoot の改造が要る (下記)。

実装に要るもの:

- wolfBoot: `dice.c` が CDI_F1 を消す前に Dev_F1 を導出する (ソフトウェア
  DICE)。ELS では CDI_F1 の slot から別 slot に HKDF してから鍵生成する
  (決定的 EccKeyGen は種の slot を上書きする)。
- 境界: NS 側が Dev_F1 の公開鍵取得と署名をできること。候補は (a) Secure 側が
  起動時に Dev_F1 を固定 key id の PSA 鍵として置き、NS は `psa_open_key` /
  `psa_export_public_key` / `psa_sign_hash` を使う (境界が PSA 標準のまま)、
  (b) `o4d_sec` に公開鍵取得と署名のサービスを足す。(a) を優先して検討する。
- NS 側: `psa_generate_key` / `psa_destroy_key` を使わなくなる。
  `enrolled()` の不一致 (証明書の公開鍵 ≠ 今回の Dev_F1) が再登録の契機になる。

### 10.5 進め方

- **Step 0 (割り切り、実装しない): 運用者がオフラインで証明書を入れる。**
  EAT も証明書サーバも使わない。デバイスが PSA の RNG で鍵を作り公開鍵
  (CSR) を出し、運用者が手元の CA で署名して証明書だけを入れる (秘密鍵は
  外に出さない。運用者が鍵ペアごと注入する形は避ける)。証明書の書き込み口は
  出荷後に閉じる (1 回限り、プロビジョニングモード中のみ、または認証付き)。
  信頼の根拠は運用者の物理的な管理だけで、ファームウェアの状態は示さない。
- **Step 1: 現状の実装 (登録時のみ、方式 4)。概ね完了 (8 章、9 章)。**
  デバイス鍵は RNG で生成した PSA 永続鍵で、鍵保管庫に保存される。F1 を
  更新しても鍵と証明書はそのまま使える (10.2 の課題が残る)。
- **Step 2: Dev_F1 の実装 (登録時のみ、方式 4 のまま)。完了 (10.9)。** sim、次に
  MCXN947 のソフトウェア DICE。登録の流れは変えず、CSR の鍵を Dev_F1 に
  替える。テスト: 登録、再起動で同じ鍵と証明書、v2 に入れ替えると鍵が
  変わり古い証明書が使えないこと。鍵が変わると `enrolled()` が偽になり、
  デバイスは自動的に再登録を試みる (未登録の v2 なら Verifier が拒否)。
- **Step 3: 更新の運用 (10.7)。** 事前発行 (方式 A) を本命、起動後の再登録
  (方式 B) を後退時の手段とする。同じ DeviceID の再登録を受けるサーバ側の方針
  (旧証明書の置き換えと失効、SVN によるロールバック防止、バージョンごとの
  リファレンス値)、期限前の再発行 (`/simplereenroll`、方式 2 との併用)。
  テスト: 登録済みの v2 へ更新 → 再発行に成功し旧証明書は使えない、
  未登録の v2 → 拒否。
- その先: ELS のハードウェア DICE (slot 7 = CDI_F0 から DeviceID と IAK と
  Dev_F1 を枝分かれさせる)。中長期に Attested TLS (方式 3、SEAT) を wolfSSL
  で試す。

### 10.6 段階ごとの保証範囲 (2026-11-28)

|        | 発行時に保証すること | 発行後 | 現場の証明書サーバ |
|--------|----------------------|--------|--------------------|
| Step 0 | 運用者の管理 (物理) | なし | 不要 |
| Step 1 | F0/F1 の測定値、実機であること、CSR 鍵の持ち主 | なし (遠隔アテステーションを足せば可) | 工場発行なら省ける |
| Step 2 | 同上 | 鍵が F1 に結び付く | 必須 |
| Step 3 | 同上 | 同上 + 更新時の再発行 | 必須 (運用方針も) |

- **Step 1 が Step 0 に足すもの。** 発行時に EAT 付き CSR で次の 3 点を暗号で
  確かめる。(1) F0/F1 の測定値をリファレンス値と照合 (2) Cert_F0 → Cert_F1 →
  EAT の署名の連鎖で、登録済み DeviceID を持つ実機であること (3) EAT 内の
  H(CSR 公開鍵) で、CSR の鍵がそのデバイスのものであること。nonce が 3 点の
  鮮度を保証する。Step 0 ではこの 3 点を運用者の物理的な管理で担保している。
  証拠に置き換わるので、デバイスが手元になくても遠隔で発行できる。
- **保証が届く範囲は登録した場所で決まる。** 工場で登録すれば工場を出るまで
  (Step 0 と大差ない)。設置先で登録すれば、流通・倉庫・設置業者を経て
  ユーザの手に渡るまでの F0/F1 の改変を検出できる (サプライチェーン攻撃)。
- **セキュアブートとの違い。** wolfBoot は「正しく署名されているか」をデバイス
  内で判断する。Step 1 の照合は「リファレンス値に登録された版か」をサーバ側で
  判断し、基準を後から変えられる。署名鍵の漏洩による正規署名の改変版や、
  ロールバック防止のない古い脆弱な版も拒否できる (MCXN947 の負のテスト:
  正しく署名された未登録の v2 を Verifier が拒否、9 章)。
- **検出できないもの。** 測定しない領域 (設定データ、鍵保管庫、測定対象外の
  パーティション)、UDS の漏洩 (正しい EAT を偽造できる。ソフトウェア DICE では
  UDS の保護の強さが保証の上限で、ELS 移行はこの上限を上げるため)、
  ハードウェアの改造。
- **Step 1 + 遠隔アテステーション。** EAT にはすでに F0/F1 の測定値が入って
  いるので、サーバに「nonce → EAT → 判定」だけの口を足せば、起動時・更新後・
  定期的に状態を確かめられる (デバイス側の EAT 生成も `verify.go` もそのまま
  使える。IAK は CDI_F1 由来なので更新後もごまかせない)。Step 2 との違いは、
  状態を知るのに毎回 Verifier に問い合わせる (Background-Check) か、
  証明書の検証だけで分かる (Passport) か。また Step 1 では TLS 鍵が状態に
  結び付かないので、合格したデバイスと TLS の相手が同じ状態であることは
  セッションとの結び付け (6 章 16) がないと保証できない。管理サーバだけが
  状態を知ればよいならこれで足り、通信相手すべてが証明書だけで判断するなら
  Step 2 が要る。
- **Step 1 でも証明書サーバが意味を持つ場合。** 工場に CA/RA と署名権限を
  置きたくない (工場では DeviceID の公開鍵を登録するだけにし、発行は後から
  信頼できる場所で行う)、運用者が自分の CA で LDevID を出したい (BRSKI)、
  鍵の漏洩後に鍵を作り直す、暗号の移行 (PQC、CA の世代交代)。これらを
  考えないなら、工場発行 (IDevID 型、期限は 99991231235959Z) で割り切れる。

### 10.7 F1 更新と証明書更新の同期 (2026-11-30)

Dev_F1 は H(F1) から起動のたびに導出し、保存しない。更新後の F1' で起動した
時点で旧鍵は導出できなくなる。証明書の更新をファームウェア更新とどう同期
させるかを、事前発行 (本命) と起動後の再登録 (後退時の手段) の 2 段構えで
決める。

#### 方式 A (本命): 事前発行

secure 側 (layer 0) は CDI_F0 を使えるので、予約中の F1' について
CDI_F1' = KDF(CDI_F0, H(F1')) を先に計算できる。旧 Dev_F1 が使える間に新しい
鍵の CSR を作り、一般的な EST と同じ鍵の交換 (`/simplereenroll`) にする。

| 時点 | 動作 |
|---|---|
| 1. F1 で動作中 | 更新イメージを取得し、更新用の領域に置く |
| 2. 新しい鍵の CSR | secure 側が置かれたイメージの H(F1') と版を読み、CDI_F1' → Dev_F1' を導出する。DeviceID で Dev_F1' の証明書 (TcbInfo = F1' の測定値と版) を発行し、Dev_F1' で CSR に署名する。CDI_F1' は消し、秘密鍵は secure 側から出さない |
| 3. 再登録 | 旧 Dev_F1 の証明書で相互認証の TLS をつなぎ、`/simplereenroll` で新しい鍵の CSR を送る。EAT は F1 (現在の状態) のもので、challenge に新しい鍵のハッシュを入れる |
| 4. 受け取り | 新しい証明書を「次の証明書」として保存してから更新を予約し、再起動する |
| 5. F1' で起動 (確定前) | 決まった計算なので同じ Dev_F1' が導出され、次の証明書と一致する。サーバに接続せず証明書が使える |
| 6. 確定 | 確定してから次の証明書を現在の証明書に繰り上げる。巻き戻した場合は旧鍵と旧証明書がそのまま使える |

- **前もって発行しても安全な理由。** まだ起動していない版の鍵に証明書を出す
  が、その鍵は F1' が実際に起動したときにしか導出できない。F1' が起動しなければ
  証明書は使われず、イメージを差し替えれば H(F1') が変わって別の鍵になる。
  状態との結び付きは発行時点ではなく使う時点の導出で強制される。発行時点では
  「F1' がリファレンス値に登録された版か」を H(F1') で照合すればよい。
- **条件。**
  1. 前もって計算する測定値を起動時と一致させる。wolfBoot の測定値は署名付き
     ヘッダの HDR_SHA384 なので、置かれたイメージから同じ値が取れる。
  2. secure 側が CDI_F0 を使える。起動時にしか CDI_F0 がない厳密な DICE では
     2 を起動時に行う (再起動が 1 回増える)。wolfOTA-Core のソフトウェア DICE は
     動作中も UDS から計算できる (攻撃面であり、今もある弱点)。ELS では
     slot 7 を残せば同様。
  3. secure 側は決まった形の CSR に署名するだけ。NS に Dev_F1' での任意の署名
     を許すと F1 が F1' になりすませる。secure 側は CertificationRequestInfo の
     公開鍵が Dev_F1' であることを確かめてから署名する。
  4. 置かれたイメージの署名確認は無駄な発行を防ぐためのもので、安全性の根拠
     ではない (未署名のイメージは起動せず、鍵は実体を持たない)。
  5. サーバ側の証拠: F1 の EAT (鮮度、現在の状態、新しい鍵の結び付け) と、
     DeviceID が発行した Dev_F1' の証明書 (予約中の版のハッシュ X)。Verifier は
     X をリファレンス値と照合し、証明書の公開鍵が CSR と同じことを確かめる。
     PSA の EAT には予約中の版を表す claim がないため、TcbInfo 付きの証明書で
     表した (EAT の manifests claim (RFC 9711) に載せる形もあり得る。標準化
     されていない部分)。
  6. 使われなかった事前発行の証明書は、一定時間後にサーバ側で失効させる。
  7. F0 (wolfBoot) の更新には使えない。CDI_F0 と DeviceID が変わる。

#### 方式 B (後退時の手段): 起動後の再登録

事前発行の証明書がないまま F1' で起動した場合 (別経路で更新を入れた、
事前発行が通信障害で失敗した、保存領域を失った)。

| 時点 | 動作 |
|---|---|
| 1. F1' で起動 (確定前) | 保存済みの証明書の公開鍵が Dev_F1' と一致しない |
| 2. 再登録 | nonce → EAT (F1' の測定値、H(Dev_F1')) → CSR → `/simpleenroll`。旧鍵は使えないので `/simplereenroll` ではなく新規登録の形。同じデバイスかは DeviceID で判断する |
| 3a. 成功 | 証明書を保存してから確定する |
| 3b. 拒否 | 確定せずに再起動する。F1 に戻ると Dev_F1 も元どおり導出され、旧証明書が使える |

起動から登録完了までは証明書がない。この間の TLS はサーバ認証だけで、
デバイスの認証は EAT で行う (現在の EST サーバと同じ)。

#### 共通の決め事

- 配布の前に F1' のリファレンス値を登録する。順番が逆だと全台が拒否される。
- 旧証明書の失効は、デバイスが新しいファームウェアを確定してから。再登録を
  受けた時点で失効させると、巻き戻したときに証明書がなくなる。デバイス側も
  確定するまで旧証明書を消さない。
- Verifier による拒否と通信の失敗を区別する。拒否はすぐ巻き戻し、通信の
  失敗はしばらく再試行する。
- 同じ F1 のまま期限が来た場合は鍵が変わらないので、`/simplereenroll` で
  同じ鍵のまま再発行する。同じ F1 で鍵も替えるなら KDF に世代番号を足す
  (世代番号は保存が要る)。

#### 標準との対応

| 部分 | 標準・ドラフト | 定めている範囲 |
|---|---|---|
| 確定前の状態、確定、巻き戻し | PSA Firmware Update API 1.0 | TRIAL 状態、`psa_fwu_accept()` / `psa_fwu_reject()`。確定の条件はアプリケーションに任せている。wolfBoot の TESTING と `wolfBoot_success()` が相当 |
| リファレンス値の事前登録 | RFC 9334 (Reference Value Provider)、CoRIM (draft-ietf-rats-corim) | 役割と形式 |
| 証拠付きの CSR | draft-ietf-lamps-csr-attestation、RFC 7030 | CSR に証拠を載せる形式。`/simplereenroll` は今の証明書が有効な前提 |
| 更新結果の報告 | draft-ietf-suit-report | SUIT の処理結果の報告形式 (Informational、2026-06 の -22 時点で EAT との組み合わせは議論中) |
| デバイス内での再発行 | TCG DICE Attestation Architecture、Open Profile for DICE、DMTF SPDM の AliasCert モデル | layer 0 が起動のたびに Alias 証明書を作り直す (10.8) |

旧証明書の失効時期、拒否と通信失敗の区別、DeviceID による置き換えの扱い、
予約中の版の証拠の形式は、どの文書にも見当たらない。運用方針として決める。

#### TLS と EST の初回登録問題

証明書のない状態で EST サーバにつなぐ問題は EST の初回登録で一般的に起きる。
RFC 7030 は既存の証明書 (IDevID) による TLS クライアント認証、HTTP 層の認証、
証明書を使わない TLS、帯域外の承認を想定している。wolfOTA-Core はサーバ認証
だけの TLS と EAT で、IDevID の代わりにアテステーションの証拠を使う。

RFC 7030 3.5 節は `tls-unique` を CSR の challengePassword に入れて CSR を TLS
セッションに結び付ける。TLS 1.3 では RFC 9266 の `tls-exporter` を使う。6 章
16 はこれを出発点にする。

一般的な EST の更新では旧鍵と新しい鍵が重なる期間を作れるので、この問題は
初回登録だけに現れる。DICE で鍵を状態に結び付けると重なりが自然には
できず、更新のたびに初回登録になる。方式 A は secure 側で重なりを作る方法で
ある。

### 10.8 デバイス内発行と証明書サーバの使い分け (2026-11-30)

デバイス内発行 (TCG の ECA 型) は、layer 0 が DeviceID (または ECA 鍵) で
Dev_F1 の証明書を起動のたびに発行し、TcbInfo を載せる形。Cert_F1 (IAK の
証明書) はすでにこの形。

| # | 条件 | 崩れたとき | 現状 |
|---|---|---|---|
| 1 | 発行する鍵が F1 より下の層にあり、F1 から触れない | F1 が任意の状態や鍵の証明書を出せる | DeviceID は secure 側、NS からは psa_call のみ |
| 2 | 測定値を発行する側が自分で測る | 申告をそのまま証明してしまう | wolfBoot の測定値を secure 側が載せる |
| 3 | 発行する層が信頼できる (測定され、更新が管理されている) | すべての証明書が無意味になる | F0 の測定値と secure boot。ソフトウェア DICE は UDS の保護が上限 |
| 4 | 発行元の証明書が相手の信頼の基点につながる | 相手が受け入れない | 自己署名 + 登録簿。登録簿のない相手にはつながらない |
| 5 | 受け取る側が TcbInfo を照合できる | 「実機だが状態は不明」となり、保証は Step 1 と同じ | 照合できるのは今の Verifier だけ |
| 6 | 時刻、シリアル番号、失効をデバイスなしで扱える | 期限を判断できず、版ごとの失効ができない | 期限は実質なし。版の拒否はリファレンス値で |

| 判断の軸 | デバイス内発行 | 証明書サーバ (Step 2/3) |
|---|---|---|
| TLS の相手 | TcbInfo を照合できる相手 (自社クラウド等) | 普通の PKI しか分からない相手を含む |
| 更新時の通信 | 不要 | 必要 (方式 A なら旧鍵が使える間に) |
| リファレンス値の置き場所 | 相手それぞれ | Verifier の 1 か所 |
| 版ごとの拒否、監査、失効 | 相手それぞれ、デバイス内、DeviceID 単位 | 一元的、サーバに記録、証明書単位 |

組み合わせ (ECA 型): 初回だけサーバが DeviceID (または ECA 鍵) に運用者の CA
で CA 証明書 (pathLen 0、LDevID 相当) を出し、以後は layer 0 が Dev_F1 の証明書を
デバイス内で発行する。更新時の同期は要らないが、条件 5 は残る。相手が自社の
管理サーバだけならこの形が有利で、一般の TLS サーバが相手なら証明書サーバが
要る。両方なら Dev_F1 の公開鍵に 2 枚の証明書を持たせられる。

### 10.9 実装: Dev_F1 と事前発行 (2026-11-30)

Step 2 と Step 3 の方式 A / B を sim と FRDM-MCXN947 (ソフトウェア DICE) に
実装した。

- **鍵の境界は `o4d_sec` の拡張にした (6 章 15 の結論)。** PSA の固定 key id
  を持つ鍵は永続鍵になり、起動ごとの導出のたびにフラッシュへ書き込むことに
  なる。揮発鍵は id を実装が決めるので、NS 側から固定 id で参照できない。
  `o4d_sec` に公開鍵取得と署名を足した (`device/common/include/o4d_sec.h`)。
  NS 側の `psa_generate_key` / `psa_destroy_key` は使わなくなった (パッチ
  0001 はそのまま残る)。
- **Secure 側 (`sec_dice.c`)。** CDI_F0 を Secure の RAM に保持し、
  Dev_F1 = KDF(KDF(CDI_F0, イメージの測定値), "wolfOTA Dev") を起動時に導出
  する。`O4D_SEC_NEXT_PREPARE` で UPDATE パーティションのイメージの
  HDR_SHA384 と版から Dev_F1' を導出し、DeviceID で Dev_F1' の証明書
  (O = "wolfOTA Dev"、TcbInfo layer 1 = 予約中のイメージ) を発行する。
  Dev_F1' は `O4D_SEC_NEXT_SIGN_CSR` でしか署名しない: 受け取った
  CertificationRequestInfo を解析し、version 0 で公開鍵が Dev_F1' のときだけ
  SHA-256 に署名する。Dev_F1 は任意の SHA-256/384 ハッシュに署名する (TLS)。
- **更新の状態 (`sec_rot.c`)。** wolfBoot の `wolfBoot_get_partition_state`、
  `wolfBoot_update_trigger`、`wolfBoot_success` を Secure 側で呼ぶ
  (`O4D_SEC_FWU_INFO` / `_INSTALL` / `_ACCEPT`)。PSA Firmware Update API の
  代わり。
- **NS 側 (`o4d_main.c`)。** 起動ごとに: (1) PS の証明書が今回の Dev_F1 の
  ものか、なければ事前発行の証明書 (PS uid `O4D_PS_UID_CERT_NEXT`) が合うか
  (2) どちらもなければ `/simpleenroll` (初回、または方式 B) (3) 確定前なら
  証明書があるときだけ確定し、事前発行の証明書を現在の証明書に繰り上げる
  (4) UPDATE に新しい版があれば事前発行し、成功したときだけインストールを
  予約する。事前発行の TLS は wolfCert の `wolfcert_key_from_id` で Dev_F1 を
  鍵 id 付きの鍵として渡し、`wolfcert_est_simple_reenroll` で旧証明書による
  相互認証にする。
- **サーバ側。** TLS は `RequestClientCert`。`/simplereenroll` は
  globalsign/est がクライアント証明書を CA で検証し、CSR の subject が同じで
  あることを確かめる。`Reenroll` は Verifier の結果に Dev_F1' の証明書
  (DeviceID が署名、公開鍵が CSR と同じ、TcbInfo の測定値がリファレンス値で
  版が新しい) があることを求める。発行する証明書の subject は CSR の DER を
  そのまま使う (バイト単位の比較のため)。
- **見つかった不具合。** wolfSSL の `wc_InitCert` は version を 2 (X.509 v3)
  にし、CSR にもそのまま入る。RFC 2986 は 0。Go の Verifier は version を
  見ないので今まで気付かなかった。`o4d_csr.c` で 0 にした。
- **テスト。** sim (`test/test-enroll.sh`) 28/28: 既存の 4 シナリオに加え、
  v2 の事前発行と予約、v2 の初回起動 (EST 接続なしで確定、鍵が変わる)、
  次の起動、未登録の v3 の事前発行の拒否、事前発行なしで入った v3 の確定
  拒否、次の起動で v2 に戻り元の鍵と証明書が使えること。実機
  (`test/test-hw-mcxn947.sh`) 23/23: 既存の 4 シナリオに加え、v2 の事前発行、
  リセット後のインストールと確定、未登録の v3 の事前発行の拒否。実機では
  UPDATE パーティションに 0xFF で埋めたイメージを書き込んでダウンロード完了
  とし、SWAP セクタを書き直してリセットの代わりにする。sim では
  `--install-staged` で事前発行なしのインストールを再現する。
- **残っている点。**
  1. ハードウェア DICE (`O4D_DICE_HW`、ELS) では Dev_F1 がない。
  2. 置かれたイメージの署名は確かめていない (HDR_SHA384 を読むだけ。安全性は
     10.7 の条件 4 のとおり依存しない)。
  3. 旧証明書の失効、使われなかった事前発行の証明書の失効はない。
  4. 方式 B で拒否と通信の失敗を区別していない (どちらも確定しない)。
  5. 拒否された版が UPDATE に残ると、起動のたびに事前発行を試みる。
  6. Dev_F1' が CSR 以外に署名しないことの負のテストはない。
  7. 事前発行の証明書は PS の 2 個目のオブジェクトを使う (wolfBoot の PS は
     既定で 4 個)。

## 参考

- wolfTrust: https://github.com/wolfssl/wolfTrust (`docs/Services.md`,
  `docs/Crypto-Engines.md`, `src/services/native/crypto_native.c`)
- wolfBoot: `docs/DICE.md`, `docs/MCXN947-DICE.md`, `src/dice/dice.c`,
  `include/wolfboot/secure_handoff.h`
- wolfCert: https://github.com/wolfssl/wolfcert (`wolfcert/est.h`, `wolfcert/types.h`)
- draft-ietf-lamps-csr-attestation, draft-ietf-lamps-attestation-freshness
- RFC 9783 (PSA Attestation Token), RFC 9334 (RATS)
- TCG DICE Certificate Profiles (v1.1, v1.2 RC1)、DICE Attestation Architecture
- IETF SEAT WG: https://datatracker.ietf.org/wg/seat/about/
- Android Remote Key Provisioning: https://android-developers.googleblog.com/2022/03/upgrading-android-attestation-remote.html
- Caliptra: https://chipsalliance.github.io/caliptra-web/
- IEEE 802.1AR (IDevID / LDevID), RFC 8995 (BRSKI)
