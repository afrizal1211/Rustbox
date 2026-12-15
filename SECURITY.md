# Security Policy

RustBox is a network management client. It handles router credentials, TLS
trust decisions, encrypted Winbox frames, and configuration exports, so this
policy describes the trust boundaries operators should expect and how to
report a problem.

## Supported Versions

| Version | Supported |
|---|---|
| `0.2.x` | ✅ Yes |
| `0.1.x` | ❌ No |
| `< 0.1.0` | ❌ No |

Security fixes land on the latest `0.2.x` release. Older releases are
unsupported; upgrade before reporting or testing a fix.

## Transport Encryption & Trust Boundaries

### API-TLS (8729): TOFU certificate pinning

RustBox uses `rustls` for RouterOS API-TLS. Certificates are parsed as DER and
their validity window is checked:

- Empty certificates are rejected.
- Expired and not-yet-valid certificates are rejected unless the presented
  fingerprint is already explicitly pinned.
- The SHA-256 fingerprint is recorded on first contact and must be confirmed by
  the operator before it is stored in the router profile in `config.toml`.
- Certificate rotation is blocked: a changed fingerprint raises a warning and
  requires explicit re-approval.

TOFU protects against a silent certificate swap after the first trusted
connection. It does not replace verifying the router address or fingerprint
out of band.

### Winbox M2 (8291): cryptography

- Authentication is EC-SRP5 using Curve25519 in Weierstrass form.
  Ephemerals come from `OsRng`; zero or invalid server curve points are
  rejected.
- Post-authentication frames use AES-128-CBC with a fresh random 16-byte IV
  per frame.
- Integrity uses a 20-byte HMAC-SHA1 over the plaintext M2 payload, verified in
  constant time with `Mac::verify_slice`.
- M2 array decoding is capped at `MAX_ARRAY_ELEMENTS = 4096`.
- Derived AES/HMAC keys in `StreamKeys` and `EncryptedStream` are held in
  `Zeroizing` buffers and zeroized on drop.

M2 is a reverse-engineered protocol. Handler coverage is version-specific and
validated against the CHR lab; see `SECURITY_AUDIT.md` for current evidence.

### Cleartext transports

These protocols do **not** encrypt traffic on the wire:

| Transport | Default port | Notes |
|---|---|---|
| RouterOS API | 8728/tcp | Plaintext unless wrapped externally |
| MNDP | 5678/udp | Discovery only; sends identity, board, addresses |
| MAC-Telnet | 20561/udp, raw `0x8822` | Credentials and terminal data are exposed to the L2 segment |
| Raw RoMON | `0x88BF` | Layer-2 management frames |

Use them only on an isolated management VLAN or a trusted Layer-2 segment.
Prefer API-TLS (8729) or Winbox M2 (8291) when crossing untrusted links.

## Credential Storage & Redaction Boundaries

- Passwords live in the OS secret store through `keyring`: Secret Service /
  D-Bus on Linux (with the linux-native backend enabled) and Credential Manager
  on Windows. `config.toml` contains router metadata only, never plaintext
  passwords.
- In memory, credentials use `secrecy::SecretString` and editable buffers use
  `zeroize::Zeroizing<String>`.
- M2 wire traces redact mepty password and terminal-data TLVs before they reach
  the log window.
- `SnapshotStore` redacts `password`, `secret`, `private-key`,
  `pre-shared-key`, `passphrase`, and bare `key` values before gzip/TOML
  persistence. Snapshots are for diffing, not for restoring secrets.
- Do not paste unredacted router exports, `config.toml`, or wire captures into
  a public issue.

## Host Privileges & Safe Remote Execution

- On Linux, grant only `CAP_NET_RAW` to the binary:
  `./packaging/install-linux.sh --system --setcap`. Do not run the GUI as
  `root`.
- On Windows, Layer 2 access needs Npcap plus Administrator; keep Npcap
  updated and restrict the machine to trusted networks.
- The mepty terminal (`SYS_TO = [76]`) validates command paths and attribute
  keys, quotes and escapes values, rejects NULs, newlines, brackets and
  semicolons, and caps output at 4 MiB.
- Config Diff patch application defaults to RouterOS **Safe Mode** and flags
  `/user`, `/system`, `/certificate`, and `/ip/service` changes, which require
  an explicit operator acknowledgement.

## Reporting a Vulnerability

Please report vulnerabilities privately through **GitHub Security
Advisories**:

> Repository **Security** tab → **Advisories** → **Report a vulnerability**

Do not open a public issue for an unfixed vulnerability.

Include, when possible:

- RustBox version (`rustbox --version` or the release tag) and platform.
- RouterOS version and transport (API, API-TLS, Winbox M2, MAC-Telnet, RoMON).
- A minimal reproduction: commands, packet captures, or a failing test case.
- Impact assessment and whether credentials or configuration data may leak.
- Relevant logs or fuzz inputs, with passwords, keys, and addresses redacted.

**Acknowledgment target:** within 72 hours. After triage, the maintainers will
share a remediation plan and coordinate disclosure through the advisory.

Supporting material:

- [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) — audit scope, findings and fixes.
- [`fuzz/`](fuzz/) harnesses: `fuzz_m2_frame`, `fuzz_as_value`,
  `fuzz_mndp`, `fuzz_romon`.
- `.github/workflows/fuzz.yml` runs 30-second `cargo-fuzz` smoke checks for
  each harness on relevant pushes, weekly, and on demand.
