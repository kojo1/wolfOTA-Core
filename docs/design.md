# wolfOTA-Core design notes

Status as of 2026-11-30. Decisions and open items are kept apart.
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
- How the two certificate chains relate, and the device key: section 10.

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
| `attestations[0].type` | OID identifying the PSA token. The draft defines no format OIDs. The PoC uses a UUID-based OID (ITU-T X.667) `2.25.37854860928605142238374153493122129871`. Moving to a registered OID or to CMW is **open** |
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
plans.

Measured in the sim: token 490B + certificates 1081B, the whole CSR 1901B.
wolfCert's `wolfcert_csr_build` does not include custom extensions in its
output buffer estimate (`der_cap`), so the CSR is built directly with
wolfSSL's `wc_MakeCertReq_ex` / `wc_SignCert_ex`
(`device/common/ns/o4d_csr.c`). EST itself goes through wolfCert
(`wolfcert_est_simple_enroll`).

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
| `psa_ps_set` / `_get` | Storing the device certificate (DER, uid `0x4F340001`) |
| `psa_generate_random` | Hardware only: seed of the NS-side wolfSSL DRBG |

wolfBoot's Protected Storage (`src/arm_tee_psa_ipc.c`) is only a table in RAM
(4 entries × 512B) and is lost on reset. With `WOLFBOOT_PSA_PS_PERSISTENT`
a patch writes every object also to the store of the persistent keys
(`src/psa_store.c`, the flash key vault) and reads it back on first use
(`0002-psa-persistent-storage.patch`; the RAM table becomes a cache). The
certificate thus also stays inside the boundary (on the secure side), and the
NS side never needs to write flash. `WOLFBOOT_PS_MAX_DATA` is set to 1024
(the certificate is about 450 bytes).

wolfBoot's PSA Crypto dispatch (`arm_tee_psa_ipc.c`) unconditionally turns
the lifetime of every key the NS side imports or generates into VOLATILE
(v2.10.0 and master alike). The TZ_PSA build links persistent key storage
(`src/psa_store.c`, the flash key vault), so wolfOTA-Core carries a patch that
keeps the requested lifetime with `WOLFBOOT_PSA_PERSISTENT_KEYS`
(`device/common/wolfboot/0001-psa-persistent-keys.patch`, an upstream
proposal candidate).

### 5.2 Extension

```c
/* DICE certificate chain built by the secure side (DER).
 * which: O4D_CERT_DEVICEID (layer 0, stable across image updates)
 *        O4D_CERT_IAK      (layer 1, reissued at boot when the image changes) */
int o4d_sec_get_dice_cert(int which, uint8_t* buf, size_t max, size_t* len);
```

The NS side calls it as `psa_call(O4D_SEC_HANDLE=0x40,
O4D_SEC_GET_DICE_CERT, ...)` (`o4d_sec_client.c`). On the secure side a patch
adds one service to wolfBoot's PSA dispatch (`0003-psa-extra-service.patch`:
`WOLFBOOT_PSA_EXTRA_SERVICE` / `_HANDLE`), which reaches `sec_service_call()`.
No new NSC veneer: the call goes through wolfBoot's descriptor copy and NS
address checks unchanged. The device_id is computed on the NS side from the
hash of the DeviceID public key (not part of the boundary).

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

1. wolfBoot PSA Crypto persistent keys: wolfBoot forces keys from the NS side
   to VOLATILE (5.1). Patch 0001 lifts that; the key survives a power cycle in
   the sim and on hardware (the `psa_store.c` key vault). Still to do: propose
   the patch upstream.
2. Proving where the key lives: the standard APIs alone show only that "the
   platform running a measured, legitimate image requested this key", not
   that the key is held non-exportable on the secure side. As a future
   extension, consider an API through which the secure side produces evidence
   only for keys it holds (e.g. `o4d_sec_attest_key`) and a claim that
   distinguishes it from an ordinary token.
3. The format OID for the PSA token: a UUID-based OID for now. Registered OID or CMW?
4. Upstream proposal of plan A (wolfSSL CSR arbitrary-attribute API).
5. Upstream proposal of wolfCert `getnonce`.
6. What the CA trusts the DeviceID on (registration in a ledger at
   manufacturing). A fixed allow list for now.
7. Hardware DICE (ELS) on MCXN947. The hardware port runs software DICE first
   (`WOLFBOOT_DICE_HW=0`, the UDS derived from the device UUID: test only;
   section 9). The ELS version is the next step.
8. Known wolfBoot bug: when flash starts at address 0, the measurement skips
   the first 256 bytes (NULL-pointer handling in dice.c). Report upstream.
9. Token conformance: wolfBoot's token is ESP256 / untagged, not strict
   RFC 9783. The Verifier is assumed to accept it.
10. wolfBoot's Protected Storage is RAM only (4 × 512B). Patch 0002 makes it
    persistent in the key vault, and the certificate lives in PS (5.1). Still
    to propose upstream.
11. wolfCert's `wolfcert_csr_build` does not include custom extensions in
    `der_cap` (an upstream report candidate).
12. Types in wolfBoot's PSA dispatch: the secure side declares `rot_size_t` as
    `size_t` and answers PS GET_INFO with a struct of `size_t` fields, while
    the NS client uses 32 bits. They agree on Cortex-M, but on the 64-bit sim
    `psa_ps_get` fails. Patch 0004 gives the secure side the client's types
    (an upstream proposal candidate).
13. Where the key vault sits: wolfBoot measures itself as flash [0, BOOT), and
    the DeviceID is derived from that measurement. wolfBoot's MCXN947 example
    puts the key vault inside that range (0x30000), so writing a key or the
    certificate changes the measurement (and so the DeviceID). The hardware
    port moves the vault behind the partitions (0x1E2000). Whether wolfBoot
    should exclude the vault from the measured range is to be discussed
    upstream.
14. With software DICE on MCXN947 the token carries no lifecycle claim:
    `hal_attestation_get_lifecycle()` sits inside the `WOLFBOOT_DICE_HW` block,
    so the weak default (-1) applies. The Verifier does not look at the
    lifecycle yet.
15. Boundary for the device key (10.4): can the secure side install it as a
    PSA key with a fixed key id (does wolfPSA have built-in keys?), or an
    `o4d_sec` extension? **An `o4d_sec` extension (10.9).**
16. Binding the nonce to the TLS session: a MUST in
    draft-ietf-lamps-attestation-freshness. Today only a table of expiring,
    single-use nonces (section 4).
17. Sharing CDI_F0: wolfBoot hands no CDI to the next stage, so wolfOTA-Core
    computes the DeviceID's CDI with a different formula (not the value of
    wolfBoot's `WOLFBOOT-CDI-0`). With ELS, sharing slot 7 resolves this.
18. Conformance to TCG DICE Certificate Profiles: the TcbInfo extension's
    critical flag (non-critical today), subject serialNumber (today the CN
    `dev-…` from the public key hash), the DeviceID certificate's issuer
    (self-signed + registration, or a manufacturer CA), the ECA extended key
    usage. To be checked against the text.

## 7. Plan

Step 1 (today: enrollment only, option 4, the device key is a random PSA
persistent key):
1. End-to-end in the simulator: `getnonce` → token → CSR (plan B) →
   `/simpleenroll` → store the certificate. **Done (2026-11-26, section 8)**
2. Port to FRDM-MCXN947 (software DICE). **Done (2026-11-26, section 9)**

Then (10.5):
3. Step 2: derive the device key Dev_F1 from CDI_F1. **Done (2026-11-30,
   simulator and MCXN947, 10.9)**
4. Step 3: operating updates. F1 and certificate updates are synchronized by
   pre-issuance (10.7). **Pre-issuance (method A) and the fallback
   re-enrollment (method B) implemented (2026-11-30, 10.9)**; revocation and
   the operating policy remain.
5. Hardware DICE (ELS) on MCXN947.
6. Upstream proposals (wolfSSL plan A, wolfCert `getnonce`, wolfBoot layer 0
   and the 256-byte bug).
7. Longer term: attested TLS (IETF SEAT) with wolfSSL (10.3).

## 8. Simulator implementation (2026-11-26)

### 8.1 Structure

```
device container (one run = one power-on)
  o4d-secure   process playing the secure world, built from wolfBoot's own
               sources: arm_tee_psa_ipc.c (PSA dispatch), dice.c, wolfPSA,
               wolfCOSE, wolfCrypt (wolfBoot's user_settings.h + certificate
               generation) + wolfOTA-Core's DICE layer 0 (sec_dice.c etc.);
               serves psa_call() on a Unix socket (stand-in for the NSC veneer)
  wolfboot.elf wolfBoot sim: verifies and starts o4d (fexecve)
  o4d          NS application: wolfBoot's PSA client (zephyr/src/
               arm_tee_crypto_api.c, arm_tee_attest_api.c, arm_tee_ps_api.c)
               unchanged, only psa_call() is the sim's (sim_psa_call.c);
               TCP on the host's sockets (o4d_io in sim_platform.c)
est container  globalsign/est + getnonce + evidence appraisal (server/verify)
               + a test CA (created at first start)
```

NS and secure are separate processes with separate wolfCrypt builds (NS: the
device SDK's wolfSSL v5.9.4; secure: wolfBoot's lib/wolfssl). The NS side
touches the secure side only through `psa_call()`, checked at build time
(`check-boundary`; in use: `psa_crypto_init`, `psa_generate_key`,
`psa_export_public_key`, `psa_sign_hash`, `psa_destroy_key`,
`psa_initial_attest_get_token`, `psa_ps_get`, `psa_ps_set`,
`o4d_sec_get_dice_cert`).

The application itself (`device/common/ns`) does not depend on the platform.
A target provides only `main()` (→ `o4d_run()`), the trust anchor
(`o4d_platform_trust`) and a blocking TCP client (`o4d_io_*`);
`o4d_transport.c` turns that into wolfCert's transport and wolfSSL's I/O
callbacks.

"Factory": the first power-on writes the flash image and the UDS and puts the
DeviceID certificate and the reference values into the `factory` volume (the
manufacturing records). The EST server reads it as the registration ledger
(allow list) and the reference values.

### 8.2 Usage

```sh
scripts/build.sh          # fetch deps (deps/), compile (build/sim), images
test/test-enroll.sh       # end-to-end test (recreates the volumes each time)
```

The Docker VM is short on disk, so compilation runs in the base image with
the repository bind-mounted, and only the results go into small images.

### 8.3 Test results (test-enroll.sh, 8/8 PASS)

1. A registered device enrolls: getnonce → token → CSR (1901B) →
   `/simpleenroll` → certificate issued and stored; the EST server verifies
   the evidence
2. Next power-on: the certificate in PS matches the persistent PSA key (both
   survive the power cycle on the secure side)
3. An unregistered device is refused: `DeviceID is not registered`
4. A correctly signed but unregistered build (v2): wolfBoot verifies the
   signature and boots it, and the enrollment is refused with
   `image measurement ... (v2) is not a reference value` (the KA-SAT case)

Nonce single use, expiry and the bound on outstanding nonces are covered by
Go unit tests (`server/est/nonce_test.go`).

## 9. Port to FRDM-MCXN947 (2026-11-26)

### 9.1 Structure

```
Secure  wolfBoot v2.10.0 (mcxn, WOLFCRYPT_TZ_PSA, ECC384/SHA384)
        + patches 0001-0004 (common) and board 0001 (end of the NS RAM)
        + the DICE layer 0 and o4d_sec (o4d-secure.mk: added to wolfBoot's
          make with -f, built with wolfBoot's final CFLAGS into
          build/mcxn/secure-obj)
        software DICE, UDS derived from the device UUID (test only)
NS      o4d (bare metal, newlib): the same application, device/common/ns
        + wolfBoot's PSA client and the NSC import library
        + wolfIP v1.1.0 (device/common/wolfip, the old wolfOTA's glue) on ENET
        + wolfSSL v5.9.4 / wolfCert (built for Cortex-M33 by sdk.sh)
        o4d_io waits by polling wolfIP (io_wolfip.c)
```

Flash map (2 MB):

| Address | Content | |
|---|---|---|
| 0x000000 | wolfBoot + wolfCrypt + PSA + DICE layer 0 | secure, measured |
| 0x058000 | NSC veneers | measured |
| 0x060000 | BOOT partition (o4d, 768 KB) | NS |
| 0x120000 | UPDATE partition (768 KB) | secure |
| 0x1E0000 | SWAP | secure |
| 0x1E2000 | key vault (PSA persistent keys, Protected Storage) | secure, not measured (section 6, item 13) |

NS RAM is 0x20020000-0x2004DFFF (184 KB, the range the ENET DMA reaches). o4d
is 251 KB text, 59 KB bss; the secure side 198 KB text.

The EST server is the sim's container, published on host port 9443
(`compose.yml`; 8443 may clash with the old wolfOTA). The board cannot
resolve the name through the LAN's DNS, so a build-time table points
`est.wolfota.test` at the Mac; TLS checks the name in the server certificate.
The trust anchor built in is the running EST server's CA (the sim test's
`down -v` recreates that CA: rebuild the board afterwards).

Manufacturing records: the board prints its DeviceID certificate on the
console (`O4D_PRINT_DEVICEID`); the test registers it as
`factory/devices/frdm-mcxn947.der`. `refvals.py` computes the reference values
from the build into `factory/refvals-frdm-mcxn947.json` (the EST server reads
all `refvals*.json`).

### 9.2 Usage

```sh
scripts/build.sh                       # sim and EST server images
docker compose up -d est               # the EST PKI (first time)
device/hw/frdm-mcxn947/build.sh        # wolfBoot + o4d, factory.bin
test/test-hw-mcxn947.sh                # end-to-end on the board (MCU-Link)
```

Needs arm-none-eabi-gcc, the MCUXpresso SDK (`MCUXSDK_DIR`), LinkServer,
autotools and pyserial; the board's Ethernet on the Mac's LAN (DHCP).

### 9.3 Test results (test-hw-mcxn947.sh, 9/9 PASS)

1. Factory-fresh, not registered: refused with `DeviceID is not registered`;
   the console shows the DeviceID certificate
2. Registered in the manufacturing records: getnonce → token → CSR →
   `/simpleenroll` → certificate stored in PS; the EST server verifies the
   evidence (DeviceID, the wolfBoot and v1 measurements)
3. Next power-on: the certificate in PS matches the persistent PSA key (the
   key vault survives the power cycle)
4. A correctly signed but unregistered build (v2) on the same device: wolfBoot
   boots it, and the enrollment is refused with
   `image measurement ... (v2) is not a reference value`

The wolfBoot measurement on the board matches `refvals.py`'s computation
(which reproduces the missing first 256 bytes).

## 10. Binding the device key to the firmware state (2026-11-28)

Outcome of the discussion on how the DICE certificates relate to the device
certificate, and on firmware changes after issuance. The figures correspond to
the attestation slides (p.21 "Firmware chain and certificates", p.22
"Firmware chain and device certificate").

### 10.1 Two certificate chains

```
UDS ─┬─ CDI_F0 = KDF(UDS, H(F0)) ─ AK_F0 (DeviceID) ── Cert_F0 (self-signed, TcbInfo H(F0))
     │                                  │ signs
     │                                  ▼
     └─ CDI_F1 = KDF(CDI_F0, H(F1)) ─ AK_F1 (IAK) ──── Cert_F1 (TcbInfo H(F1), version, SVN)
                                     │                   │ signs
                                     │                   ▼
                                     │       EAT: nonce || H(Dev Pub), UEID, meas_F0, F1
                                     └─ Dev Key ─ CSR (Dev Pub, AttestationBundle, self-signed by Dev Key)
                                                    │ Verifier passes
                                                    ▼
                                         product CA ── device certificate (Dev Pub, Subject = DeviceID)
```

| | DICE chain (Cert_F0 → Cert_F1 → EAT) | Device certificate |
|---|---|---|
| Trust anchor | the chip (UDS, ROM) and wolfBoot, tied in by registering the DeviceID public key at manufacturing | the product CA |
| What it states | evidence: which device, and what runs on it now | operational identity: this key belongs to this device |
| Who checks it | the Verifier only (needs the registry and reference values) | any peer (the CA certificate is enough) |
| Lifetime | one use (nonce) | until it expires |

- Why DeviceID / IAK are certificates, not values: the IAK is f(UDS,
  measurements) and changes with every update; a server without the UDS
  cannot know it in advance. The unchanging DeviceID vouches for each new IAK
  by signature, so the device is registered once. A public key sent alongside
  as a value cannot be told apart from an attacker's own key signing a forged
  token. TcbInfo states the secure side's measurement under the DeviceID's
  signature; the NS side cannot rewrite it.
- The DeviceID certificate's self-signature only shows possession of the key.
  The trust comes from the registration at manufacturing (matched by public
  key, `LoadRegistry`). A manufacturer CA issuing the DeviceID certificate
  (IEEE 802.1AR IDevID) is also possible.
- The IAK certificate's subject is the attestation public key; the DeviceID's
  private key signs it. The IAK's private key only signs tokens.
- Verifier steps: (1) the public key in Cert_F0 is registered (2) Cert_F1
  verifies with PubKey_F0 (3) the EAT verifies with PubKey_F1 (4) the nonce
  was issued here, is unexpired and unused; H(CSR public key) matches;
  meas_F0 / F1 match the TcbInfo of Cert_F0 / F1 and are reference values
  (5) the CA issues.
- Division of labour: the signature chain (private keys never leave the secure
  side) keeps out impostors; the nonce keeps out replays of old evidence (the
  role of the challenge in TLS client authentication); the key hash keeps
  evidence from being moved to another CSR. A stolen nonce gives no valid
  token: it only allows disruption (DoS).
- The device certificate translates the Verifier's verdict into standard
  X.509 (checked in the RATS background-check model, shown afterwards like a
  passport). The CSR's CN is matched against the DeviceID, so the identity
  carries over.
- Why issue in the field (EST): a certificate issued once at manufacturing and
  never renewed only needs factory issuance (IDevID). Field issuance is needed
  when the manufacturer's and the operator's CAs differ (LDevID, BRSKI
  RFC 8995), when renewal is unavoidable (key compromise, CA rollover, PQC
  migration), to keep the CA out of the factory (only the public key is
  recorded), or to check changes between shipping and deployment.

### 10.2 Problem: firmware changes after issuance

Today the device key (the CSR key, the TLS key) is a PSA persistent key: it
stays in the key vault whatever the measurements. `enrolled()` only checks
that the certificate matches the key. Hence:

- The device certificate is a snapshot taken at issuance. If F1 is replaced by
  a malicious update afterwards, the same key and certificate stay usable (any
  code running on the NS side can sign with the PSA key).
- "The device re-enrolls after an update" relies on legitimate firmware doing
  so voluntarily: it does not stop a malicious update.

The decision at issuance is sound as it is (the key hash in the EAT and the
measurement of a legitimate F1 imply that the key is the secure side's PSA
key). What is missing is the time after issuance.

### 10.3 Options and industry / standards trends

| Option | Examples | wolfOTA-Core |
|---|---|---|
| 1. Use a state-bound key (DICE alias) for authentication; an in-device ECA (the layer below) certifies it | TCG DICE Certificate Profiles (clientAuth allowed for LDevID / alias, ECA profile; v1.1 2025-04, v1.2 RC 2026-07), Caliptra (FMC / RT alias), OpenBMC / SPDM | ECA = AK_F0. Easy renewal, but judging the firmware moves from the CA to every peer |
| 2. Persistent key + short-lived certificates reissued regularly | Android Remote Key Provisioning (about two months), shorter Web PKI lifetimes | current implementation + renewal before expiry (`/simplereenroll`) |
| 3. Attestation per connection (attested TLS) | IETF SEAT WG ((D)TLS 1.3 extension / exporter, Exported Authenticators; key schedule unchanged) | future; wolfSSL could implement it; peers need a Verifier |
| 4. At enrollment only | draft-ietf-lamps-csr-attestation, Matter (DAC → NOC) | **current implementation** |

- The EAT shows the measurements taken at boot, which change only at a reboot
  (updates included). The goal is that every boot is verified at least once;
  periodic checks catch reboots the Verifier cannot see. Compromise after boot
  is invisible to all options.
- The verdict must gate access. Short-lived certificates enforce this
  automatically; long-lived certificates with remote attestation need
  revocation or a decision at the peer.

### 10.4 Decision: derive the device key from CDI_F1

```
Dev_F1 = KDF(CDI_F1, "dev_F1")      separate in purpose from AK_F1 (IAK)
```

- Derived at every boot, never stored (storing it makes it a persistent key
  again). When F1 changes the key changes, and the old device certificate
  loses its private key and becomes unusable. "Reissue after an update" is
  enforced by construction, not left to the device.
- The IAK is not used for TLS: signing peer-chosen data with the IAK could
  yield signatures indistinguishable from tokens (cross-protocol confusion).
  The PSA Attestation API only produces tokens anyway.
- The certificate is still issued by the product CA over EST after the
  Verifier passes (option 1's key + option 4's issuance); peers only trust the
  CA. No standard defines this combination as such, but its parts are
  standard (csr-attestation, clientAuth for TCG LDevID / alias).
- AK_F0 (DeviceID) stays: the only unchanging key, it anchors trust,
  certifies the next layer's keys, carries the identity across updates and
  allows recovery per layer. Updating wolfBoot (F0) changes the DeviceID and
  requires re-registration: keep F0 small.
- Cost: reissue on every legitimate update (no usable device certificate right
  after an update; EST is reachable with server-authenticated TLS). wolfBoot
  needs changes (below).

What it takes:

- wolfBoot: `dice.c` derives Dev_F1 before it erases CDI_F1 (software DICE).
  With ELS, HKDF from the CDI_F1 slot into another slot first, then generate
  the key (deterministic EccKeyGen overwrites its seed slot).
- Boundary: the NS side must get Dev_F1's public key and sign with it.
  Candidates: (a) the secure side installs Dev_F1 at boot as a PSA key with a
  fixed key id; the NS side uses `psa_open_key` / `psa_export_public_key` /
  `psa_sign_hash` (the boundary stays PSA standard); (b) add public-key and
  sign services to `o4d_sec`. (a) is looked at first.
- NS side: no more `psa_generate_key` / `psa_destroy_key`. A mismatch in
  `enrolled()` (certificate public key ≠ this boot's Dev_F1) triggers
  re-enrollment.

### 10.5 Plan

- **Step 0 (a simplification, not implemented): the operator installs a
  certificate offline.** No EAT, no certificate server. The device generates
  its key with the PSA RNG and exports the public key (CSR); the operator
  signs it with a local CA and installs only the certificate (the private key
  never leaves the device; injecting an operator-generated key pair is
  avoided). The certificate write path is closed after shipping (write once,
  provisioning mode only, or authenticated). Trust rests only on the
  operator's physical control; nothing is said about the firmware state.
- **Step 1: the current implementation (enrollment only, option 4). Mostly
  done (sections 8, 9).** The device key is a PSA persistent key generated
  from the RNG and stored in the key vault; it and its certificate survive an
  F1 update (the problem of 10.2 remains).
- **Step 2: implement Dev_F1 (enrollment only, option 4 as today). Done (10.9).** Simulator
  first, then MCXN947 software DICE. The enrollment flow stays; the CSR key
  becomes Dev_F1. Tests: enrollment; same key and certificate after a reboot;
  after switching to v2 the key changes and the old certificate is unusable.
  When the key changes `enrolled()` is false and the device tries to enroll
  again (an unregistered v2 is rejected by the Verifier).
- **Step 3: operating updates (10.7).** Pre-issuance (method A) is the main
  path, re-enrollment after boot (method B) the fallback. Server policy for re-enrollment of the same
  DeviceID (replace and revoke the old certificate, rollback protection by
  SVN, reference values per version); renewal before expiry
  (`/simplereenroll`, combined with option 2). Tests: update to a registered
  v2 → reissue succeeds and the old certificate is unusable; unregistered
  v2 → rejected.
- Then: ELS hardware DICE (DeviceID, IAK and Dev_F1 branch from slot 7 =
  CDI_F0). Longer term, try attested TLS (option 3, SEAT) with wolfSSL.

### 10.6 What each step guarantees (2026-11-28)

|        | Checked at issuance | After issuance | Certificate server in the field |
|--------|---------------------|----------------|---------------------------------|
| Step 0 | Operator's (physical) control | Nothing | Not needed |
| Step 1 | F0/F1 measurements, genuine device, owner of the CSR key | Nothing (possible with remote attestation added) | Can be dropped with factory issuance |
| Step 2 | Same | The key is bound to F1 | Required |
| Step 3 | Same | Same + reissue on update | Required (with a policy) |

- **What Step 1 adds to Step 0.** At issuance the CSR with EAT proves three
  things cryptographically: (1) the F0/F1 measurements match the reference
  values (2) the signature chain Cert_F0 → Cert_F1 → EAT shows a genuine
  device with a registered DeviceID (3) H(CSR public key) in the EAT shows
  the CSR key belongs to that device. The nonce makes all three fresh. Step 0
  covers the same three by the operator's physical control; Step 1 replaces
  that with evidence, so issuance works remotely.
- **Coverage depends on where enrollment happens.** Enrolled at the factory:
  up to leaving the factory (little more than Step 0). Enrolled at the
  installation site: tampering with F0/F1 through distribution, warehouse
  and installer up to the hand-over to the user is detected (supply-chain
  attacks).
- **Difference from secure boot.** wolfBoot decides on the device whether an
  image is correctly signed. The Step 1 check decides on the server whether
  it is a version registered in the reference values, and the criteria can
  change later. It also rejects a modified image signed with a leaked signing
  key, and an old vulnerable version where there is no rollback protection
  (MCXN947 negative test: a correctly signed but unregistered v2 is rejected
  by the Verifier, section 9).
- **Not detected.** Unmeasured regions (configuration data, the key vault,
  unmeasured partitions); a leaked UDS (a valid EAT can be forged; with
  software DICE the protection of the UDS is the upper bound, and moving to
  ELS raises it); hardware modification.
- **Step 1 + remote attestation.** The EAT already carries the F0/F1
  measurements: a server endpoint doing only "nonce → EAT → verdict" lets the
  state be checked at boot, after updates, or periodically (the device's EAT
  generation and `verify.go` are reused; the IAK derives from CDI_F1, so an
  update cannot hide). The difference from Step 2: the state is learned by
  asking the Verifier each time (Background-Check) rather than from the
  certificate alone (Passport). And in Step 1 the TLS key is not bound to the
  state, so that the attested device and the TLS peer are in the same state
  needs binding to the session (section 6, item 16). Enough when only a
  management server needs the state; Step 2 is needed when every peer judges
  from the certificate alone.
- **When a certificate server still matters for Step 1.** No CA/RA and
  signing authority at the factory (the factory only registers DeviceID
  public keys; issuance happens later in a trusted place); the operator wants
  its own LDevID (BRSKI); re-keying after a key leak; crypto migration (PQC,
  CA rollover). Without these, factory issuance (IDevID style, notAfter
  99991231235959Z) is a valid simplification.

### 10.7 Synchronizing F1 updates and certificate updates (2026-11-30)

Dev_F1 is derived from H(F1) at every boot and never stored. Once the device
boots the updated F1', the old key can no longer be derived. Certificate
updates are synchronized with firmware updates in two tiers: pre-issuance
(the main path) and re-enrollment after boot (the fallback).

#### Method A (main path): pre-issuance

The secure side (layer 0) can use CDI_F0, so it can compute
CDI_F1' = KDF(CDI_F0, H(F1')) for the staged F1' in advance. The CSR for the
new key is made while the old Dev_F1 still works, turning the update into the
usual EST rekey (`/simplereenroll`).

| Step | Action |
|---|---|
| 1. Running F1 | Download the update image and stage it in the update partition |
| 2. CSR for the new key | The secure side reads H(F1') and the version of the staged image and derives CDI_F1' → Dev_F1'. It issues a Dev_F1' certificate with the DeviceID (TcbInfo = F1' measurement and version) and signs the CSR with Dev_F1'. CDI_F1' is erased; the private key never leaves the secure side |
| 3. Re-enrollment | Mutual TLS with the old Dev_F1 certificate, `/simplereenroll` with the new key's CSR. The EAT is F1's (the current state); its challenge carries the new key's hash |
| 4. Receive | Store the new certificate as the "next certificate", then schedule the update and reboot |
| 5. Boot F1' (trial) | The same Dev_F1' is derived and matches the next certificate. The certificate works without contacting the server |
| 6. Confirm | Confirm, then promote the next certificate to current. After a rollback the old key and certificate work again |

- **Why pre-issuance is safe.** A certificate is issued for a version that
  has not booted yet, but its key can only be derived when F1' actually
  boots. If F1' never boots the certificate is never used; a replaced image
  changes H(F1') and therefore the key. The binding to the state is enforced
  by derivation at the time of use, not at issuance. At issuance it suffices
  to check H(F1') against the reference values.
- **Conditions.**
  1. The measurement computed in advance equals the one at boot. wolfBoot's
     measurement is HDR_SHA384 of the signed header, readable from the
     staged image.
  2. The secure side can use CDI_F0. With strict DICE (CDI_F0 only at boot),
     step 2 runs at boot (one more reboot). wolfOTA-Core's software DICE can
     compute it from the UDS at run time (an attack surface that exists
     today); ELS can do the same if slot 7 is kept.
  3. The secure side only signs a CSR of a fixed form. Arbitrary signatures
     with Dev_F1' would let F1 impersonate F1'. The secure side checks that
     the public key in the CertificationRequestInfo is Dev_F1' before signing.
  4. Checking the staged image's signature only avoids wasted issuance; the
     safety does not rest on it (an unsigned image does not boot, so its key
     never exists).
  5. Evidence for the server: F1's EAT (freshness, current state, binding of
     the new key) and the Dev_F1' certificate issued by the DeviceID (hash X
     of the staged version). The Verifier checks X against the reference
     values and that the certificate's key is the CSR's. The PSA EAT has no
     claim for a staged version, so a certificate with TcbInfo carries it
     (EAT's manifests claim, RFC 9711, is another possibility; not
     standardized).
  6. An unused pre-issued certificate is revoked by the server after a while.
  7. Not usable for F0 (wolfBoot) updates: CDI_F0 and the DeviceID change.

#### Method B (fallback): re-enrollment after boot

When F1' boots without a pre-issued certificate (update installed by another
path, pre-issuance failed on the network, storage lost).

| Step | Action |
|---|---|
| 1. Boot F1' (trial) | The stored certificate's key does not match Dev_F1' |
| 2. Re-enrollment | nonce → EAT (F1' measurement, H(Dev_F1')) → CSR → `/simpleenroll`. The old key is gone, so this is an initial enrollment rather than `/simplereenroll`; the DeviceID identifies the device |
| 3a. Success | Store the certificate, then confirm |
| 3b. Rejected | Reboot without confirming. Back on F1, Dev_F1 is derived again and the old certificate works |

There is no certificate from boot until enrollment completes. TLS is then
server-authenticated only and the device is authenticated by the EAT (as the
EST server does today).

#### Common rules

- Register the F1' reference values before distribution; otherwise every
  device is rejected.
- Revoke the old certificate only after the device confirms the new firmware.
  Revoking at re-enrollment leaves a rolled-back device without a certificate.
  The device also keeps the old certificate until it confirms.
- Distinguish rejection by the Verifier from network failure: roll back at
  once on rejection, retry for a while on network failure.
- At expiry with the same F1 the key does not change: `/simplereenroll`
  reissues for the same key. Changing the key with the same F1 needs a
  generation number in the KDF (which must be stored).

#### Mapping to standards

| Part | Standard / draft | What it covers |
|---|---|---|
| Trial state, accept, rollback | PSA Firmware Update API 1.0 | TRIAL state, `psa_fwu_accept()` / `psa_fwu_reject()`; the accept criteria are left to the application. wolfBoot's TESTING and `wolfBoot_success()` are equivalent |
| Registering reference values first | RFC 9334 (Reference Value Provider), CoRIM (draft-ietf-rats-corim) | Role and format |
| CSR with evidence | draft-ietf-lamps-csr-attestation, RFC 7030 | Evidence in the CSR; `/simplereenroll` assumes a valid current certificate |
| Reporting update results | draft-ietf-suit-report | Report format for SUIT processing (Informational; combination with EAT still discussed at -22, June 2026) |
| Reissue inside the device | TCG DICE Attestation Architecture, Open Profile for DICE, DMTF SPDM AliasCert model | Layer 0 recreates the Alias certificate at every boot (10.8) |

When to revoke the old certificate, rejection versus network failure,
replacement keyed by the DeviceID, and the evidence format for a staged
version appear in none of them: operating policy.

#### TLS and the EST bootstrap problem

Connecting to an EST server without a certificate is the usual EST initial
enrollment problem. RFC 7030 foresees TLS client authentication with an
existing certificate (IDevID), HTTP-layer authentication, certificate-less
TLS, or out-of-band approval. wolfOTA-Core uses server-authenticated TLS plus
the EAT: attestation evidence in place of an IDevID.

RFC 7030 section 3.5 binds the CSR to the TLS session with `tls-unique` in
challengePassword; TLS 1.3 uses `tls-exporter` (RFC 9266). Section 6, item 16
starts from there.

Ordinary EST renewals can overlap old and new keys, so the problem appears
only at initial enrollment. With DICE binding the key to the state there is
no natural overlap and every update becomes an initial enrollment. Method A
creates the overlap in the secure side.

### 10.8 Issuance inside the device versus a certificate server (2026-11-30)

Issuance inside the device (TCG ECA model): layer 0 issues the Dev_F1
certificate with the DeviceID (or an ECA key) at every boot, with TcbInfo.
Cert_F1 (the IAK certificate) is already made this way.

| # | Condition | If it fails | Today |
|---|---|---|---|
| 1 | The issuing key is below F1 and out of F1's reach | F1 can certify any state or key | DeviceID in the secure side; NS only via psa_call |
| 2 | The issuer takes the measurements itself | Claims are certified as given | The secure side puts wolfBoot's measurements |
| 3 | The issuing layer is trustworthy (measured, updates controlled) | Every certificate is meaningless | F0 measurement and secure boot; with software DICE the UDS protection is the bound |
| 4 | The issuer's certificate chains to the peer's trust anchor | The peer refuses it | Self-signed + registry; peers without the registry cannot chain |
| 5 | The receiver can check the TcbInfo | "Genuine but state unknown": no better than Step 1 | Only the Verifier can |
| 6 | Time, serial numbers and revocation work without the device | No expiry decisions, no per-version revocation | Practically no expiry; versions rejected by reference values |

| Criterion | Inside the device | Certificate server (Step 2/3) |
|---|---|---|
| TLS peers | Peers that can check TcbInfo (own cloud) | Including peers that know only ordinary PKI |
| Network at update | Not needed | Needed (with method A, while the old key works) |
| Where reference values live | At every peer | In one Verifier |
| Per-version rejection, audit, revocation | Per peer, in the device, per DeviceID | Central, logged on the server, per certificate |

Combination (ECA model): once, the server issues the DeviceID (or an ECA key)
a CA certificate from the operator's CA (pathLen 0, an LDevID); from then on
layer 0 issues the Dev_F1 certificate inside the device. No synchronization
is needed at update, but condition 5 remains. Favourable when the only peers
are the operator's management servers; ordinary TLS servers need a
certificate server. With both, the Dev_F1 public key can carry two
certificates.

### 10.9 Implementation: Dev_F1 and pre-issuance (2026-11-30)

Step 2 and methods A / B of Step 3 are implemented in the simulator and on
FRDM-MCXN947 (software DICE).

- **The key boundary is an `o4d_sec` extension (resolves section 6, item
  15).** A PSA key with a fixed key id is persistent, so deriving it at every
  boot would write flash every boot; a volatile key's id is chosen by the
  implementation and cannot be referred to by a fixed id from the NS side.
  `o4d_sec` gained public-key and signing services
  (`device/common/include/o4d_sec.h`). The NS side no longer uses
  `psa_generate_key` / `psa_destroy_key` (patch 0001 stays).
- **Secure side (`sec_dice.c`).** CDI_F0 stays in secure RAM; Dev_F1 =
  KDF(KDF(CDI_F0, image measurement), "wolfOTA Dev") is derived at boot.
  `O4D_SEC_NEXT_PREPARE` derives Dev_F1' from the HDR_SHA384 and version of
  the image in the UPDATE partition and issues its certificate with the
  DeviceID (O = "wolfOTA Dev", TcbInfo layer 1 = the staged image). Dev_F1'
  signs only through `O4D_SEC_NEXT_SIGN_CSR`: it parses the
  CertificationRequestInfo and signs its SHA-256 only with version 0 and
  Dev_F1' as the public key. Dev_F1 signs any SHA-256/384 hash (TLS).
- **Update state (`sec_rot.c`).** wolfBoot's `wolfBoot_get_partition_state`,
  `wolfBoot_update_trigger` and `wolfBoot_success` are called on the secure
  side (`O4D_SEC_FWU_INFO` / `_INSTALL` / `_ACCEPT`), in place of the PSA
  Firmware Update API.
- **NS side (`o4d_main.c`).** At every boot: (1) is the certificate in PS
  for this boot's Dev_F1, or else does the pre-issued one (PS uid
  `O4D_PS_UID_CERT_NEXT`) fit (2) neither: `/simpleenroll` (initial, or
  method B) (3) in trial, confirm only with a certificate, then promote the
  pre-issued certificate (4) a newer image in UPDATE: pre-issuance, and
  schedule the installation only if it succeeded. The pre-issuance TLS hands
  Dev_F1 to wolfCert as a key with a key id (`wolfcert_key_from_id`) and
  authenticates with the old certificate (`wolfcert_est_simple_reenroll`).
- **Server side.** TLS uses `RequestClientCert`. For `/simplereenroll`
  globalsign/est verifies the client certificate against the CA and checks
  the CSR subject is the same. `Reenroll` requires the Verifier's result to
  include a Dev_F1' certificate (signed by the DeviceID, same public key as
  the CSR, TcbInfo measurement a reference value with a newer version).
  Issued certificates take the CSR's subject DER as is (the comparison is
  byte for byte).
- **Bug found.** wolfSSL's `wc_InitCert` sets version 2 (X.509 v3), which
  also went into the CSR; RFC 2986 says 0. The Go verifier does not look at
  it, so it went unnoticed. `o4d_csr.c` sets 0.
- **Tests.** Simulator (`test/test-enroll.sh`) 28/28: the four existing
  scenarios plus pre-issuance and scheduling of v2, the first boot of v2
  (confirmed without contacting EST, the key changes), the next boot,
  pre-issuance refused for the unregistered v3, v3 installed without
  pre-issuance not confirmed, and the next boot back on v2 with its key and
  certificate. Hardware (`test/test-hw-mcxn947.sh`) 23/23: the four existing
  scenarios plus pre-issuance for v2, installation and confirmation after a
  reset, pre-issuance refused for the unregistered v3. On hardware a
  0xFF-padded image loaded into the UPDATE partition stands for a completed
  download, and rewriting the SWAP sector stands for a reset. The simulator
  reproduces an installation without pre-issuance with `--install-staged`.
- **Open points.**
  1. No Dev_F1 with hardware DICE (`O4D_DICE_HW`, ELS).
  2. The staged image's signature is not checked (only its HDR_SHA384 is
     read; safety does not depend on it, 10.7 condition 4).
  3. No revocation of the old certificate or of unused pre-issued ones.
  4. Method B does not tell rejection from network failure (neither
     confirms).
  5. A refused version left in UPDATE is retried for pre-issuance at every
     boot.
  6. No negative test that Dev_F1' signs nothing but its CSR.
  7. The pre-issued certificate is a second PS object (wolfBoot's PS holds 4
     by default).

## References

- wolfTrust: https://github.com/wolfssl/wolfTrust (`docs/Services.md`,
  `docs/Crypto-Engines.md`, `src/services/native/crypto_native.c`)
- wolfBoot: `docs/DICE.md`, `docs/MCXN947-DICE.md`, `src/dice/dice.c`,
  `include/wolfboot/secure_handoff.h`
- wolfCert: https://github.com/wolfssl/wolfcert (`wolfcert/est.h`, `wolfcert/types.h`)
- draft-ietf-lamps-csr-attestation, draft-ietf-lamps-attestation-freshness
- RFC 9783 (PSA Attestation Token), RFC 9334 (RATS)
- TCG DICE Certificate Profiles (v1.1, v1.2 RC1), DICE Attestation Architecture
- IETF SEAT WG: https://datatracker.ietf.org/wg/seat/about/
- Android Remote Key Provisioning: https://android-developers.googleblog.com/2022/03/upgrading-android-attestation-remote.html
- Caliptra: https://chipsalliance.github.io/caliptra-web/
- IEEE 802.1AR (IDevID / LDevID), RFC 8995 (BRSKI)
