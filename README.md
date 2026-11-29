# wolfOTA-Core

wolfOTA-Core is the foundation of the wolfOTA framework. On top of the
attestation key (IAK) that wolfBoot derives with DICE, it provides the DICE
certificate chain and the issuance of a device certificate through EST
(wolfCert), using a CSR that carries the attestation evidence.

See [docs/design.md](docs/design.md) for the design details.
日本語版: [README_jp.md](README_jp.md)

```
UDS ──DICE──> DeviceID key (layer 0) ──issues──> IAK certificate (layer 1)
                                                  │
wolfBoot: IAK = f(UDS, wolfBoot, image) ──signs──> PSA attestation token
                                                  │
device: CSR + AttestationBundle (token, IAK cert, DeviceID cert)
        ──EST /simpleenroll──> CA appraises the evidence ──> device certificate
```

## Scope

In scope:

- DeviceID (layer 0) and IAK (layer 1) certificates with TCG DICE TcbInfo,
  generated on the secure side
- Attestation evidence carried in the CSR (draft-ietf-lamps-csr-attestation)
- Freshness through an EST nonce (draft-ietf-lamps-attestation-freshness)
- EST `/simpleenroll` with wolfCert, and storage of the issued certificate
- Server side: a minimal pre-issuance hook that appraises the evidence
- The device key bound to the firmware (Dev_F1 from CDI_F1), and its
  certificate for a staged update obtained before the installation
  (`/simplereenroll`), confirmed on the update's first boot

Out of scope for now: MQTT and the broker, the management CLI, firmware
distribution and deployment, runtime remote attestation and quarantine,
revocation, renewal at expiry and unenrollment, building the CA/PKI (a fixed test CA is used), and
the network stack (the simulator connects with plain sockets).

The full-scenario PoC is in [kojo1/wolfOTA](https://github.com/kojo1/wolfOTA).

## Secure / non-secure boundary

The device application uses only the PSA Certified APIs provided by wolfBoot
(`WOLFCRYPT_TZ_PSA`) plus a single extension:

- PSA Initial Attestation: `psa_initial_attest_get_token`, `_get_token_size`
- PSA Protected Storage: `psa_ps_set`, `psa_ps_get`, `psa_ps_remove` (the
  device certificate, and the one pre-issued for an update)
- `psa_generate_random` (hardware: seed of the NS-side DRBG)
- `o4d_sec` (`device/common/include/o4d_sec.h`), also over `psa_call()`:
  - DICE certificates (DeviceID, IAK, Dev_F1' of a staged image)
  - public key of and signatures with the device key Dev_F1, derived from
    CDI_F1 at every boot, never stored or exported, changing with the image
    (design 10.4)
  - public key of the staged image's key Dev_F1', which signs nothing but
    its own CSR (pre-issuance, design 10.7)
  - update state, scheduling the installation, confirming it (a stand-in
    for PSA Firmware Update)

Small patches to wolfBoot (`device/common/wolfboot/`): persistent keys from
the NS side (0001), persistent Protected Storage in the key vault (0002), one
extra PSA service for `o4d_sec` (0003), and the NS client's 32-bit size types
on the secure side (0004, for 64-bit hosts).

## Simulator

```sh
scripts/build.sh          # fetch dependencies, compile, Docker images
test/test-enroll.sh       # end-to-end test
```

The device consists of a process playing the secure world (wolfBoot's PSA
services and the DICE layer 0) and the NS application (`o4d`) that the
wolfBoot sim starts; the two are connected only by `psa_call()`. The EST
server hands out nonces and appraises the evidence in the CSR before it
issues a certificate. The test covers enrollment of a registered device, the
key (the same Dev_F1 derived again) and certificate after a reboot, rejection
of an unregistered device, rejection of correctly signed but unregistered
firmware, and updates: the new version's key certified in advance by
`/simplereenroll` with the old certificate and used on the first boot after
the update without contacting EST, then confirmed; pre-issuance refused for an
unregistered version; an unregistered version installed without
pre-issuance is not confirmed and rolled back, and the previous key and
certificate work again. See sections 8 and 10.9 of the design notes.

## FRDM-MCXN947

```sh
scripts/build.sh                       # the EST server image (as above)
docker compose up -d est               # its PKI (first time)
device/hw/frdm-mcxn947/build.sh        # wolfBoot (secure) + o4d (non-secure)
test/test-hw-mcxn947.sh                # end-to-end on the board
```

wolfBoot runs in the secure world with its PSA services, the DICE layer 0 and
`o4d_sec`; the same application runs bare metal in the non-secure world on
wolfIP over the board's Ethernet. The EST server is the sim's container,
published on host port 9443. The test registers the board from its console
and covers refusal before registration, enrollment, the key and certificate
after a reset, refusal of correctly signed but unregistered firmware, and
updates (pre-issuance for v2, confirmation on its first boot, pre-issuance
refused for the unregistered v3).
Needs arm-none-eabi-gcc, the MCUXpresso SDK (`MCUXSDK_DIR`), LinkServer,
autotools and pyserial; the board on the Mac's LAN. See sections 9 and 10.9
of the design notes. DICE runs in software for now (the UDS is derived from the
device UUID: test only).

## Related standards

The standards wolfOTA-Core implements or builds on. "Status" gives the stage
of a draft; drafts may still change and have to be tracked.

### PSA Certified (Arm)

| Standard | Where it is used |
|---|---|
| PSA Certified Crypto API | `psa_generate_random` (the device key through `o4d_sec`, 10.9) |
| PSA Certified Attestation API | `psa_initial_attest_get_token`: the PSA token as evidence |
| PSA Certified Secure Storage API | `psa_ps_set` / `psa_ps_get`: storage of the device certificate |
| PSA Certified Firmware Framework for M (FF-M) | the `psa_call()` client API; `o4d_sec` is called through it too |

### TCG

| Standard | Where it is used |
|---|---|
| DICE Layering Architecture | the layers UDS → CDI → layer 0 (DeviceID) / layer 1 (IAK) |
| DICE Attestation Architecture | the TcbInfo extension (`2.23.133.5.4.1`) in the DeviceID / IAK certificates |
| DICE Certificate Profiles | the layout of the DeviceID / IAK certificates |

### IETF RFCs

| RFC | Standard | Where it is used |
|---|---|---|
| [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334) | RATS Architecture | roles: Attester (the device), Verifier (the EST pre-issuance hook), reference values |
| [RFC 9783](https://www.rfc-editor.org/rfc/rfc9783) | Arm's PSA Attestation Token | format and claims of the evidence (nonce, UEID, measurements of the SW components) |
| [RFC 9711](https://www.rfc-editor.org/rfc/rfc9711) | Entity Attestation Token (EAT) | basis of the PSA token (UEID and others) |
| [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) | COSE: Structures and Process | the token's signature (COSE_Sign1) |
| [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) | Fully-Specified Algorithms for JOSE and COSE | the token's signature algorithm, ESP256 |
| [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) | CBOR | encoding of the token |
| [RFC 7030](https://www.rfc-editor.org/rfc/rfc7030) | Enrollment over Secure Transport (EST) | certificate issuance with `/simpleenroll` (wolfCert) |
| [RFC 2986](https://www.rfc-editor.org/rfc/rfc2986) | PKCS #10 (CSR) | the CSR that carries the evidence |
| [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) | X.509 certificate and CRL profile | DeviceID / IAK / device certificates |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) | TLS 1.3 | EST transport (the device uses TLS 1.3) |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | HKDF | DICE key derivation (UDS, measurements → CDI → keys) |
| [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) | Base64 (base64url) | the getnonce nonce |

### IETF drafts

| Draft | Status | Where it is used |
|---|---|---|
| [draft-ietf-lamps-csr-attestation](https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/) | submitted to the IESG | the AttestationBundle in the CSR (token, IAK / DeviceID certificates) |
| [draft-ietf-lamps-attestation-freshness](https://datatracker.ietf.org/doc/draft-ietf-lamps-attestation-freshness/) | WG document | EST `/getnonce` and the nonce in the challenge |
| [draft-ietf-rats-msg-wrap](https://datatracker.ietf.org/doc/draft-ietf-rats-msg-wrap/) (CMW) | WG document | not adopted; a candidate for identifying the token format (design notes, section 6, item 3) |

### Algorithms and others

| Standard | Where it is used |
|---|---|
| FIPS 186-5 (ECDSA), NIST P-256 | DeviceID / IAK / TLS keys, signatures of the token and certificates |
| FIPS 180-4 (SHA-256 / SHA-384) | key hash in the challenge (SHA-256), wolfBoot's measurements (SHA-384) |
| ITU-T X.667 (UUID-based OID `2.25.…`) | format OID of the PSA token in the CSR (provisional) |

## Directory layout

| Path | Contents |
|---|---|
| `device/common/ns/` | NS application (key, nonce, CSR, EST) |
| `device/common/secure/` | Secure-side additions (DICE layer 0, the o4d_sec service) |
| `device/common/include/` | The boundary extension (`o4d_sec.h`) |
| `device/common/wolfboot/` | Patches to wolfBoot |
| `device/common/wolfip/` | wolfIP glue for hardware (DHCP, TCP), with patches |
| `device/hw/sim/` | Host simulator (wolfBoot sim) |
| `device/hw/frdm-mcxn947/` | NXP FRDM-MCXN947 port (wolfBoot config, board, SDK) |
| `server/est/` | EST server with the pre-issuance hook and the nonce endpoint |
| `server/verify/` | Evidence appraisal |
| `docker/base/` | Build base image (device SDK) |
| `scripts/` | Fetching dependencies and building |
| `test/` | Tests |
| `docs/` | Design notes |

`deps/` (fetched dependencies) and `build/` (outputs) are not committed.

## Note on the global gitignore

The author's global ignore excludes `Makefile`, `config.h` and `.gitignore`
(and directories named `server`, `client`, `benchmark` and `spec`), so
`.gitignore` re-includes them. Add `.gitignore` itself with `git add -f`.
