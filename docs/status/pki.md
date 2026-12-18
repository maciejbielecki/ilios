# Status: PKI work package (`crates/ilios-pki`)

Pure library used by the server (CA side) and the agent (client side).
Implements ARCHITECTURE.md §5 "Identity and enrollment". rustls 0.23 + ring
only; rcgen 0.14 for certificate/CSR generation; x509-parser 0.18 for parsing.

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| `CertificateAuthority::generate` (P-256, CA:TRUE pathlen 0 critical, KU keyCertSign+cRLSign, random 128-bit serial) | verified | `ca::tests::ca_generate_properties` parses the result with x509-parser and checks every property | Validity starts 5 min in the past (clock skew) |
| `CertificateAuthority::from_pem` / `cert_pem` / `key_pem` / `fingerprint` / `not_after` | verified | `ca_pem_round_trip_and_validation`: reloaded CA issues certs that verify against the original; wrong key, leaf cert, 2 certs and garbage are rejected | Key must be unencrypted PKCS#8 "PRIVATE KEY" (ring can't load SEC1) |
| `issue_server_cert` (IP/DNS SANs, EKU serverAuth, key returned) | verified | `server_cert_names_and_usage` + all TLS round trips | First name is also the CN; non-ASCII DNS names are rejected (use punycode) |
| `issue_agent_cert` from CSR (PoP verified, only the public key used, CN=uuid, O=ILIOS Agent, SAN URI, EKU clientAuth, random serial) | verified | `agent_cert_from_csr_ignores_requested_subject_and_extensions` (CSR asks for CA:TRUE, serverAuth, DNS SAN, other CN; none of it appears) | CSR must be ecdsa-with-SHA256 from a P-256 key |
| CSR tampering / unsupported keys / malformed input | verified | `tampered_csr_is_rejected` (every single-bit flip + public-key swap), `unsupported_csr_keys_are_rejected` (P-384, Ed25519), `malformed_csr_never_panics` (every truncation, trailing data, base64 noise) | |
| `generate_key_and_csr`, `csr_for_key` (renewal with the same key), `cert_matches_key` | verified | `generated_csr_and_renewal_with_same_key` | |
| `cert_info_from_der` / `cert_info_from_pem` (serial, fingerprint, CN, agent id, is_ca, validity) | verified | unit tests + the mTLS test derives the agent id from the server-side peer cert | `agent_id`: SAN URI first, CN-as-UUID fallback. Does not verify signatures. |
| Garbage input never panics | verified | `garbage_never_panics` (300 pseudo-random buffers), `truncated_certificates_never_panic`, PEM garbage tests | |
| `fingerprint_der`, `normalize_fingerprint`, `sha256_hex`, `constant_time_eq`, `random_token` | verified | `util::tests::*` | |
| `tls::pinned_ca_verifier` / `client_config_pinned` | verified | real TLS over 127.0.0.1: OK (DNS + IP names, upper-case colon pin); wrong pin, leaf pinned instead of CA, wrong server name, pinned CA merely appended to a foreign chain, chain without CA, expired leaf, CA as end-entity, clientAuth-only cert → all rejected | Pin compared in constant time |
| `tls::client_config_mtls` / `tls::server_config(…, client_auth_optional)` | verified | mTLS OK and agent id read from peer cert; client cert from other CA rejected (optional true and false); expired client cert rejected; no cert + required → rejected; no cert + optional → accepted, no peer cert; client rejects server from other CA | |
| `tls::server_config_no_client_auth` | verified | `https_config_offers_h2_and_http11` (negotiates http/1.1 when the client asks for it) | |
| TLS 1.3 / ALPN / explicit ring provider | verified | round trips negotiate `h2` with no process-default provider installed (tests never call `install_default`) | |
| `signing` (Ed25519, `tag ‖ 0x00 ‖ sha256`, keygen, public_from_secret, key_id, streaming sha256) | verified | good / tampered digest / tampered sig / wrong context / wrong key / malformed; RFC 8032 test vector 1 for key derivation | |
| `EnrollmentBundle` encode/decode | verified | round trips; 21 malformed cases with specific error messages; every truncation rejected; `Debug` redacts token | |
| `secure_fs` on Linux (0600 files at creation, 0700 dirs, atomic temp+rename) | verified | `unix_modes`, `write_replace_and_check`, `private_dir` in WSL Ubuntu | |
| `secure_fs` on Windows (protected DACL: current user, SYSTEM, Administrators) | verified | `windows_acl_verified_with_icacls`: SDDL starts `D:P` and holds the user SID; `icacls` shows exactly 3 `(F)` entries, no `(I)`; dirs show `(OI)(CI)(F)` and new children inherit owner-only; a file with `Everyone:(R)` is reported non-private | Non-elevated session |
| End-to-end enrollment → AgentLink (public API only) | verified | `tests/enrollment_flow.rs` | |
| No aws-lc / openssl / native-tls | verified | `cargo tree -p ilios-pki -e normal --prefix none` lists none of them | |

## Reproduce

```
cargo test -p ilios-pki                              # Windows: 43 unit + 1 integration
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-pki     # Linux:   42 unit + 1 integration
cargo clippy -p ilios-pki --all-targets
cargo tree -p ilios-pki -e normal --prefix none | Select-String 'aws-lc|openssl|native-tls'   # no output
```

The unit counts differ because some `secure_fs` tests are OS-specific
(Windows: icacls + SDDL parser; Linux: mode bits).

## Known limitations

* The CA private key is only accepted as unencrypted PKCS#8 PEM. Encryption at
  rest with the master key is the server's job (`key_pem()` → encrypt → store).
* No CRL/OCSP. Revocation is enforced by the server (serial lookup in
  `agent_certificates`) as ARCHITECTURE.md §5 specifies.
* `cert_info_from_*` only reads certificates. Call them only on certificates
  rustls has already verified.
* Zeroization is best effort. Our PEM strings and the rcgen key DER are wiped
  on drop, but ring's internal key schedule and rustls' `PrivateKeyDer` copies
  are outside our control.
* `secure_fs::is_private` is a best-effort check: on Unix it does not check the
  owner uid; on Windows it parses the SDDL of the DACL. `create_private_dir`
  only restricts the final directory, not parents it creates.
* On Windows, the temp file is restricted right after creation, before any
  content is written. There is a short window where an *empty* file has the
  inherited ACL.
* Server-cert DNS names must be ASCII. Use punycode for IDNs.

## Requests to MASTER

1. rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider()` ("no
   support for post-quantum algorithms"). The only alternative is aws-lc-rs,
   which the policy forbids. The binaries' mandated
   `rustls::crypto::ring::default_provider().install_default()` line therefore
   emits a deprecation warning everywhere. `ilios-pki` handles this with a local
   `#[allow(deprecated)]` in `tls::provider()`. Other crates can call
   `ilios_pki::tls::provider()` and install it with
   `Arc::unwrap_or_clone(provider).install_default()`, or add the same allow.
   Consider documenting this in CONTRIBUTING.md.
2. Note for the server team: tonic's `ServerTlsConfig` cannot take a
   `rustls::ServerConfig`. To use `tls::server_config` (optional client auth on
   one port), serve over a tokio-rustls acceptor stream
   (`Server::builder().serve_with_incoming(...)`). Read the peer certificate
   from the connection info and derive the agent id with `cert_info_from_der`.
