# wolfOTA-Core design notes

Status as of 2026-11-26. Decisions and open items are kept apart.
日本語版: [design_jp.md](design_jp.md)

## 1. Positioning and scope

On top of the IAK (Initial Attestation Key) that wolfBoot derives with DICE,
wolfOTA-Core provides the DICE certificate chain (DeviceID and IAK
certificates) and the issuance of a device certificate through wolfCert (EST).

- In scope: IAK → DeviceID / IAK certificates → CSR with attestation evidence
  → EST `/simpleenroll` → receiving and storing the device certificate. On the
  server, the minimum needed: the EST pre-issuance hook and evidence appraisal.
- Out of scope: MQTT and the broker, the management CLI, FWU / deployment,
  runtime remote attestation and quarantine, certificate renewal and
  unenrollment, building the CA / PKI (a fixed test CA is used), and the
  network stack such as wolfIP (the simulator may use plain sockets).

The full-scenario version is kept frozen in
[kojo1/wolfOTA](https://github.com/kojo1/wolfOTA). Its operational features
will later be rebuilt as applications on top of this repository.

## 2. Attestation model

### 2.1 Why the derived (DICE) model

Attestation keys come in two kinds: keys independent of the device state
(TPM, the provisioned IAK of TF-M, wolfTrust) and keys derived from the
measurements (DICE).

| | Fixed key (TPM / wolfTrust) | Derived key (DICE / wolfOTA-Core) |
|---|---|---|
| IAK | Generated, stored, fixed | f(UDS, measurements); changes with the image |
| Measurements | Signed as claims | Built into the key itself |
| Certificate chain | Not needed (public key registered at the factory) | Needed |

Under the threat of a compromised legitimate OTA distribution system shipping
"correctly signed malicious firmware" (KA-SAT style), a fixed-key design lets
the malicious firmware use the same IAK and report good measurements. With a
derived key, a malicious image cannot reach the legitimate IAK. wolfOTA-Core
relies on this property.

wolfTrust (wolfSSL's SPM) uses a TF-M style fixed IAK (generated at random by
the Vault in the provisioning lifecycle state), and the wolfBoot handoff
(`WOLFBOOT_SECURE_APP`, `include/wolfboot/secure_handoff.h`) carries no CDI,
so wolfTrust is not adopted for now. It remains a candidate replacement for
the secure-side implementation in the future (possible as long as the
boundary API of section 5 is kept).

### 2.2 Scope of the wolfBoot DICE implementation (master, 2026-11-25)

`src/dice/dice.c` is unchanged since v2.10.0.

- Works only with `WOLFCRYPT_TZ_PSA` (wolfBoot resident as the secure-side TEE).
- PSA Initial Attestation: untagged COSE_Sign1, ESP256. Claims: nonce, UEID,
  implementation ID (optional), lifecycle (optional), two SW components
  (wolfboot, boot-image).
- Key modes: software DICE (`hal_uds_derive_key` → HKDF chain), provisioned
  IAK, hardware DICE (`hal_dice_*` hooks; on MCXN947 the ELS: the ROM DICE
  places the initial CDI in keyslot 7 and wolfBoot mixes in the boot-image
  into slot 11).
- Challenge length: 32, 48 or 64 bytes.
- **Missing**: DeviceID / Alias keys, X.509, TcbInfo, CSR; handing a CDI to
  the next stage; production UDS provisioning (MCXN947 software DICE only has
  the UUID hash of `WOLFBOOT_UDS_UID_FALLBACK_FORTEST`).

### 2.3 What wolfOTA-Core adds

- Layer 0: DeviceID key = f(UDS, wolfBoot measurement), unchanged by image
  updates. DeviceID certificate (self-signed, TCG DICE TcbInfo = wolfBoot).
- Layer 1: IAK certificate for wolfBoot's IAK (issued by DeviceID,
  TcbInfo = boot-image measurement), reissued by the secure side at boot.
- The implementation brings over `sec_dice.c` and the common part of the
  wolfBoot patch from the old wolfOTA. Deriving DeviceID touches the UDS, so it
  can only live on the secure side. Upstreaming to wolfBoot will be proposed
  later (`hal_dice_deviceid_*` hooks, layer 0 in `dice.c`).

## 3. Carrying the evidence in the CSR

Follow [draft-ietf-lamps-csr-attestation](https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/)
(submitted to the IESG).

```asn1
id-aa-attestation ::= { id-aa 59 }      -- formerly id-aa-evidence
AttestationBundle ::= SEQUENCE {
    attestations SEQUENCE SIZE (1..MAX) OF AttestationStatement,  -- { type, stmt }
    certs        SEQUENCE SIZE (1..MAX) OF LimitedCertChoices OPTIONAL }
```

| Element | Contents |
|---|---|
| `attestations[0].type` | OID identifying the PSA token. The draft defines no format OIDs. The PoC uses a private OID (or wraps it in CMW). **Open** |
| `attestations[0].stmt` | The PSA token (COSE_Sign1) wrapped in an OCTET STRING |
| `certs` | IAK certificate, DeviceID certificate |
| Binding to the CSR key | The hash of the CSR public key goes into the challenge (section 4) |

Implementation: wolfSSL's `wc_MakeCertReq` cannot carry arbitrary CSR
attributes (only challengePassword / unstructuredName; arbitrary extensions go
inside extensionRequest with `WOLFSSL_CUSTOM_OID`). wolfCert's
`WolfCertCertMeta::customize` receives the `Cert*`.

- Plan B (first): carry the AttestationBundle as a custom extension inside
  extensionRequest, getting the end-to-end path working without modifying
  wolfSSL.
- Plan A (proposed upstream in parallel): add a CSR arbitrary-attribute API to
  wolfSSL and carry the bundle in the `id-aa-attestation` attribute as the
  standard specifies.

The server (Go) parses `RawTBSCertificateRequest` itself and handles both
plans. The CSR is expected to be about 2KB. The buffer limits along the
wolfCert / EST path still need checking.

## 4. Freshness

Follow the EST extension of
[draft-ietf-lamps-attestation-freshness](https://datatracker.ietf.org/doc/draft-ietf-lamps-attestation-freshness/)
(WG document -10; the specification may still change).

```
GET /.well-known/est/getnonce
→ 200  Content-Type: application/est-attestation-freshness+json
       Cache-Control: no-store
       { "nonce": "<base64url>", "expiry": 600 }
```

Challenge (64 bytes):

```
challenge = nonce(32B) || SHA-256(SubjectPublicKeyInfo of the CSR)
```

Changed from the old wolfOTA's SHA-256(nonce || purpose || TLS key hash).
With no hash in between, the Verifier can check the values in the token
directly. The purpose is dropped because the EST endpoint distinguishes it.

Checks by the Verifier (EST pre-issuance hook):

1. The nonce was issued by this server, is within its lifetime and unused
2. The key hash matches the CSR public key
3. The token signature verifies with the IAK certificate, and the chain from
   IAK to DeviceID verifies
4. The DeviceID is on the allow list (a fixed file in this scope)
5. The measurements match the reference values (a fixed file)

The draft makes it a MUST to bind the nonce request and the CSR through the
same TLS session or a cookie. The nonce is a single-use value issued by the
server and the token is signed by the IAK, so a stolen nonce cannot produce a
valid token. The PoC uses a "single-use nonce table with expiry" and adds the
session binding later. A cap on outstanding nonces limits DoS through mass
requests.

Implementation: add a `getnonce` call to wolfCert (same shape as
`wolfcert_est_get_csr_attrs`; an upstream proposal candidate). Add a
`getnonce` handler and the nonce table to the EST server (globalsign/est).

## 5. NS / secure boundary API

Within this scope the NS side uses only PSA standard APIs plus one extension
on the secure side.

### 5.1 PSA standard (provided over NSC by wolfBoot `WOLFCRYPT_TZ_PSA`)

| API | Use |
|---|---|
| `psa_initial_attest_get_token` / `_get_token_size` | Evidence (64-byte challenge) |
| `psa_generate_key` / `psa_open_key` | TLS key: persistent, ECC P-256, `SIGN_HASH`, not exportable |
| `psa_export_public_key` | SPKI for the CSR and the hash for the challenge |
| `psa_sign_hash` | CSR self-signature, TLS CertificateVerify |
| `psa_destroy_key` | Disposal on re-enrollment |
| `psa_ps_set` / `_get` / `_get_info` / `_remove` | Storing the device certificate |

### 5.2 Extension

```c
/* DICE certificate chain built by the secure side (DER).
 * which: O4D_CERT_DEVICEID (layer 0, stable across image updates)
 *        O4D_CERT_IAK      (layer 1, reissued at boot when the image changes) */
int o4d_sec_get_dice_cert(int which, uint8_t* buf, size_t max, size_t* len);
```

Four arguments fit the NSC register-passing limit. The device_id is computed
on the NS side from the hash of the DeviceID public key (not part of the
boundary).

### 5.3 Changes from the old wolfOTA

| Old | New |
|---|---|
| `o4d_nsc_identity` (everything in one structure) | `o4d_sec_get_dice_cert` × 2; device_id derived on the NS side |
| `o4d_nsc_store_*` slot 1 (returns the TLS private key in plaintext to NS) | Removed; PSA Crypto persistent key |
| `o4d_nsc_store_*` slot 2 (certificate) | `psa_ps_*` |
| `o4d_nsc_fwu_*` × 10 | Out of scope |
| `o4d_sec_start`, stack meters | Simulator test helpers, not part of the boundary |

### 5.4 NS-side flow

```
psa_generate_key / psa_export_public_key        → TLS key and SPKI
GET /.well-known/est/getnonce                    → nonce
psa_initial_attest_get_token(nonce || H(SPKI))   → token
o4d_sec_get_dice_cert(DEVICEID / IAK)            → certificate chain
wolfcert_csr_build (+AttestationBundle, signed with psa_sign_hash)
EST /simpleenroll                                → psa_ps_set(device certificate)
```

wolfCert / wolfSSL use the PSA key through wolfCert's CryptoCb key offload
(dev_id + key_id): one CryptoCb routes ECC signing to `psa_sign_hash`.

## 6. Open items and checks

1. wolfBoot PSA Crypto persistent keys: can `psa_open_key` open the key after
   a reboot (through `psa_store.c`)? Check on hardware.
2. Proving where the key lives: the standard APIs alone show only that "the
   platform running a measured, legitimate image requested this key", not
   that the key is held non-exportable on the secure side. As a future
   extension, consider an API through which the secure side produces evidence
   only for keys it holds (e.g. `o4d_sec_attest_key`) and a claim that
   distinguishes it from an ordinary token.
3. The format OID for the PSA token (private OID or CMW).
4. Upstream proposal of plan A (wolfSSL CSR arbitrary-attribute API).
5. Upstream proposal of wolfCert `getnonce`.
6. What the CA trusts the DeviceID on (registration in a ledger at
   manufacturing). A fixed allow list for now.
7. Which comes first on MCXN947: hardware DICE (ELS) or software DICE. The old
   wolfOTA hardware ran software DICE (`WOLFBOOT_DICE_HW=0`).
8. Known wolfBoot bug: when flash starts at address 0, the measurement skips
   the first 256 bytes (NULL-pointer handling in dice.c). Report upstream.
9. Token conformance: wolfBoot's token is ESP256 / untagged, not strict
   RFC 9783. The Verifier is assumed to accept it.

## 7. Plan

1. End-to-end in the simulator: `getnonce` → token → CSR (plan B) →
   `/simpleenroll` → store the certificate.
2. Port to FRDM-MCXN947.
3. Upstream proposals (wolfSSL plan A, wolfCert `getnonce`, wolfBoot layer 0
   and the 256-byte bug).

## References

- wolfTrust: https://github.com/wolfssl/wolfTrust (`docs/Services.md`,
  `docs/Crypto-Engines.md`, `src/services/native/crypto_native.c`)
- wolfBoot: `docs/DICE.md`, `docs/MCXN947-DICE.md`, `src/dice/dice.c`,
  `include/wolfboot/secure_handoff.h`
- wolfCert: https://github.com/wolfssl/wolfcert (`wolfcert/est.h`, `wolfcert/types.h`)
- draft-ietf-lamps-csr-attestation, draft-ietf-lamps-attestation-freshness
- RFC 9783 (PSA Attestation Token), RFC 9334 (RATS)
