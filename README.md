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
- `o4d_sec_get_dice_cert(which, buf, max, len)`: the DeviceID or IAK certificate

## Directory layout

| Path | Contents |
|---|---|
| `device/common/` | Device-side code shared by all targets |
| `device/hw/sim/` | Host simulator (wolfBoot sim) |
| `device/hw/frdm-mcxn947/` | NXP FRDM-MCXN947 port |
| `server/est/` | EST server with the pre-issuance hook and the nonce endpoint |
| `server/verify/` | Evidence appraisal |
| `test/` | Tests |
| `docs/` | Design notes |

## Note on the global gitignore

The author's global ignore excludes `Makefile`, `config.h` and `.gitignore`
(and directories named `server`, `client`, `benchmark` and `spec`), so
`.gitignore` re-includes them. Add `.gitignore` itself with `git add -f`.
