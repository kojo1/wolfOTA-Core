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

Out of scope for now: MQTT and the broker, the management CLI, firmware
update and deployment, runtime remote attestation and quarantine, certificate
renewal and unenrollment, building the CA/PKI (a fixed test CA is used), and
the network stack (the simulator connects with plain sockets).

The full-scenario PoC is in [kojo1/wolfOTA](https://github.com/kojo1/wolfOTA).

## Secure / non-secure boundary

The device application uses only the PSA Certified APIs provided by wolfBoot
(`WOLFCRYPT_TZ_PSA`) plus a single extension:

- PSA Initial Attestation: `psa_initial_attest_get_token`, `_get_token_size`
- PSA Crypto: `psa_generate_key`, `psa_open_key`, `psa_export_public_key`,
  `psa_sign_hash`, `psa_destroy_key` (the TLS key never leaves the secure side)
- PSA Protected Storage: `psa_ps_set`, `_get`, `_get_info`, `_remove`
  (not used for now: wolfBoot's PS is RAM only and lost on reset, so the
  device certificate is kept as a file on the NS side)
- `o4d_sec_get_dice_cert(which, buf, max, len)`: the DeviceID or IAK certificate

A small patch to wolfBoot lets the NS side create persistent keys
(`device/common/wolfboot/0001-psa-persistent-keys.patch`).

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
key surviving a reboot, rejection of an unregistered device, and rejection of
correctly signed but unregistered firmware. See section 8 of the design notes.

## Directory layout

| Path | Contents |
|---|---|
| `device/common/ns/` | NS application (key, nonce, CSR, EST) |
| `device/common/secure/` | Secure-side additions (DICE layer 0, the o4d_sec service) |
| `device/common/include/` | The boundary extension (`o4d_sec.h`) |
| `device/common/wolfboot/` | Patches to wolfBoot |
| `device/hw/sim/` | Host simulator (wolfBoot sim) |
| `device/hw/frdm-mcxn947/` | NXP FRDM-MCXN947 port (not started) |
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
