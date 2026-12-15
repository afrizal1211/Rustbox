# RustBox Security Audit

Date: 2026-12-15
Scope: `rustbox-protocol`, `rustbox-storage`, `rustbox-ui`, `packaging/`,
`.github/workflows/ci-release.yml`.

Disclosure and trust-boundary policy: [`SECURITY.md`](SECURITY.md).

`rustbox-app` is not a crate in this workspace; the workspace contains the
four crates above.

## Summary

| Area | Finding | Severity | Status |
|---|---|---|---|
| Dependencies | `cargo audit` against the RustSec advisory DB (1650 advisories, 508 locked crates) | — | **0 vulnerabilities reported** |
| M2 crypto | HMAC verified with `Mac::verify_slice` (constant-time) | Good | Verified |
| M2 crypto | HMAC key was 16 bytes and MAC covered a sequence number | High | **Fixed**: 20-byte key, plaintext-only MAC |
| M2 crypto | AES/HMAC keys and credentials not redacted everywhere | Medium | **Fixed**: `Zeroizing`, `SecretString`, redacted `Debug`/trace |
| M2 IV | IV came from `ThreadRng` | Low | **Fixed**: `OsRng` for IV and ephemeral key |
| EC-SRP5 | Zero peer point could flow into scalar multiplication | Medium | **Fixed**: explicit invalid-point rejection |
| TLS TOFU | Empty/expired certificates were not rejected | Medium | **Fixed**: empty, not-yet-valid and expired checks; pin overrides expiry |
| mepty | Attribute values were interpolated into a RouterOS script | High | **Fixed**: path/key validation, quoting/escaping, unsafe characters rejected |
| mepty | Terminal output had no size bound | Medium | **Fixed**: 4 MiB cap |
| M2 wire trace | Trace could contain mepty password/terminal data | High | **Fixed**: sensitive TLVs redacted in the trace buffer |
| Snapshots | Saved `.rsc` could contain plaintext secrets | High | **Fixed**: secret attributes redacted before gzip/TOML write |
| Config Diff | Patch application defaulted to non-Safe Mode and did not flag risky sections | Medium | **Fixed**: Safe Mode default on, high-risk acknowledgement gate |
| CI | No explicit token permissions; Npcap SDK unverified | Medium | **Fixed**: `contents: read`, SHA-256 pin |
| Packaging | Loose umask / missing tool checks | Low | **Fixed**: `umask 022`, `cargo` check on Windows |

## Dependency and supply chain

- `cargo audit` (cargo-audit 0.23.0) loaded 1650 RustSec advisories and scanned
  508 locked dependencies: **no vulnerable or unmaintained crates reported**.
- `.github/workflows/ci-release.yml` now has top-level
  `permissions: { contents: read }`.
- The Windows Npcap SDK download is verified before extraction:
  `npcap-sdk-1.13.zip` SHA-256
  `dad1f2bf1b02b787be08ca4862f99e39a876c1f274bac4ac0cedc9bbc58f94fd`.
- Linux CI installs `libxkbcommon-dev`, `libxkbcommon-x11-dev`,
  `libgtk-3-dev`, `libdbus-1-dev`, `pkg-config`.

## Cryptography and transport

- **Constant-time MAC:** `EncryptedStream::decrypt_sequence` uses
  `mac.verify_slice(&tag)` (`hmac::Mac`), never slice equality.
- **IV and key lifecycle:** IVs and EC-SRP5 ephemerals use
  `rand::rngs::OsRng`. `StreamKeys` is `Zeroize` with `#[zeroize(drop)]`;
  `EncryptedStream` keeps AES/HMAC keys in `Zeroizing<[u8; N]>`.
  `StreamKeys`' `Debug` is manual and prints `<redacted>`.
- **Reference crypto vector:** `crypto_matches_reference_vector` asserts
  AES/HMAC keys and exact ciphertext against the reference implementation.
- **EC-SRP5:** `process_challenge` rejects zero server X coordinates and
  points that lift to infinity (`InvalidServerPoint`), with a
  no-panic regression test.
- **TLS TOFU:** `TofuCertificate` rejects empty certificates, records the
  presented SHA-256 fingerprint, accepts an explicitly pinned fingerprint,
  and otherwise rejects not-yet-valid, expired, or mismatched certificates.
  Tests cover pinning, rotation rejection, and empty DER.

## Credentials, logs and snapshots

- `Credentials`, stored session passwords and TLS prompt passwords use
  `secrecy::SecretString`; editable password buffers use
  `zeroize::Zeroizing<String>`.
- `credentials_debug_redacts_password` proves `Debug` never prints the secret.
- M2 wire traces now redact user key 1 (password) and key 2 (terminal data);
  `trace_redacts_password_and_terminal_data` covers this.
- `SnapshotStore::save` runs `sanitize_rsc` before compression. Values for
  `password`, `secret`, `private-key`, `pre-shared-key`, `passphrase` and bare
  `key` are replaced with `<redacted>`. `snapshots_redact_secrets_before_disk`
  decompresses the saved file and asserts the plaintext is absent.
- `RouterProfile` has no password field, and
  `serialized_config_never_contains_password` asserts TOML output contains no
  password/secret.
- Snapshots are redacted, not encrypted: they are intended for diffing, not
  for restoring secrets.

## Command injection and untrusted parsers

- API words are length-prefixed binary; `words_are_binary_safe` round-trips
  `"; /system reboot] $()\n` unchanged.
- `as_value_command` only accepts a path matching
  `[A-Za-z0-9/_.-]+`, validates attribute keys, wraps values in quotes, escapes
  `\`, `"` and `$`, and rejects newlines, NULs, `[`, `]` and `;`. Injection
  cases are covered by `as_value_command_rejects_or_escapes_injection`.
- Bounds checks exist in M2 TLV decoding, MNDP TLVs, RoMON packet/mesh frames
  and MAC-Telnet headers. Regression coverage includes all-prefix truncation
  tests, hostile M2 array counts, and malformed RoMON/MNDP frames.
- mepty output is capped at 4 MiB per command.
- Residual risk: these are targeted malformed-input tests, not coverage-guided
  fuzzing in CI. Four `cargo-fuzz` (`libfuzzer-sys`) targets now live under
  `fuzz/fuzz_targets/` for M2 frames/encrypted envelopes, `as-value` parsing
  and command sanitization, MNDP, and RoMON L2 frames, with seed corpora in
  `fuzz/seeds/`. Continuous 30-second smoke checks for all four targets run
  in `.github/workflows/fuzz.yml` (nightly, `cargo-fuzz`, on relevant pushes,
  weekly, and on demand). `nightly` and `cargo-fuzz` are not installed in the
  local audit environment, so the 10-second smoke runs were not executed
  there.

## Config Diff and packaging

- The patch modal now defaults Safe Mode to on, computes
  `high_risk_statements` for `/user`, `/system`, `/certificate` and
  `/ip/service`, lists them, and requires an "I understand the risk"
  acknowledgement before Apply.
- `packaging/install-linux.sh`: `umask 022`, builds as `$SUDO_USER` under
  sudo, verifies `cap_net_raw+ep` with `getcap`, removes a shadowing
  `~/.local/bin/rustbox`, and refreshes desktop/icon caches.
- `packaging/install-windows.ps1`: fails fast when `cargo` is missing; uses
  `Join-Path` and quoted paths for the install directory, icon and shortcut.

## Verification

```text
cargo fmt --all -- --check                                  clean
cargo clippy --workspace --all-targets -- -D warnings       clean
cargo test --workspace                                     193 passed, 9 ignored
cargo build --release --bin rustbox                         succeeded
cargo audit                                                0 vulnerabilities
```
