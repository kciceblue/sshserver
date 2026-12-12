# sshserver — Encrypted Sync Server for Just Another Terminal

`sshserver` is an optional, single-user, **Apache-2.0-licensed Go sync server** designed to run on a Linux or macOS host explicitly trusted by the user. Normal SSH destinations remain strictly agentless and never run this service.

The server enforces a **loopback-only, opaque-record persistence boundary**: it binds exclusively to literal loopback addresses (`127.0.0.1` / `::1`), stores only client-encrypted records (`XChaCha20-Poly1305`) and minimal sync metadata, performs no vault cryptography, and parses no private keys. Per [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) §2, base mode trusts the sync host with confidentiality (because a full host compromise exposes both the instance secret file and wrapped vault key); optional passphrase mode adds protection against host compromise, subject to offline guessing.

---

## Architecture & Security Boundaries

```mermaid
flowchart LR
    C["Client Device<br/>(Client-Side Vault Crypto:<br/>XChaCha20-Poly1305)"] -->|"SSH Local Port Forward<br/>(Loopback Only)"| H["sshserver HTTP API<br/>(Loopback Only; 127.0.0.1 / ::1 Defaults)"]
    SSH1["Verified SSH Session<br/>(One-Time Enrollment)"] -->|"Owner-Only Unix Socket<br/>(enrollment create --format=json)"| ENR["Enrollment Bootstrap<br/>(5-Min Single-Use Grant +<br/>Instance Secret to Enrolling Client)"]
    SSH2["Verified SSH Session<br/>(Normal Sync Discovery)"] -->|"Read-Only CLI<br/>(endpoint show --format=json)"| DISC["Endpoint Discovery<br/>(Protocol Version, Public UUIDs,<br/>Loopback Port — No Secret/Grant)"]
    H --> A["Hash-Only Auth Layer<br/>(Device Tokens + Grant Hashes)"]
    A --> DB["Opaque Record Store<br/>(cgo-Free Trimmed go-sqlite3<br/>+ Owner-Only 32B Instance Secret File)"]
    D["Transactional Deploy Engine<br/>(deploy preview -> SHA-256 -> apply / recover; direct rollback)"] --> SVC["User Service Manager<br/>(systemd --user / LaunchAgent / Foreground)"]
```

### Hard Security Invariants
- **Loopback-only transport:** `init` and `serve` refuse non-loopback listeners, unsafe ownership, symlinks, hard links, and mixed partial installations. Clients reach the server over an authenticated SSH tunnel.
- **Opaque client-encrypted storage (mode-specific trust boundary):** The running service never decrypts vault records or parses private keys; plaintext device credentials are hashed before SQLite persistence, and the 32-byte instance secret resides in a separate owner-only regular file (never written to SQLite, CLI flags, environment variables, or service unit files). Base mode still trusts the host OS/administrator with vault confidentiality; optional passphrase mode protects against host compromise against offline guessing limits ([`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) §2).
- **Transactional, fail-closed deployment:** `deploy preview` emits deterministic canonical JSON without mutating the host; `deploy apply` and `deploy recover` require the exact SHA-256 of the preview bytes and re-verify the locked plan under `flock`-attested lifecycle/initialization leases before touching binaries or service units.

---

## Implemented V1 Runtime (`runtime/`)

The V1 loopback data plane and deployment engine are implemented under [`runtime/`](runtime/README.md) (~170 Go source and test files):

| Component | Package / Path | Scope |
|---|---|---|
| **HTTP API & Sync Plane** | `runtime/internal/api`, `runtime/internal/store` | Retry-safe opaque envelope & record persistence, snapshot reads, device listing, revocation, and token rotation |
| **Auth, Bootstrap & Discovery** | `runtime/internal/auth`, `runtime/internal/cli` | Owner-only Unix socket enrollment (`enrollment create`), read-only `endpoint show --format=json` discovery, 5-min single-use grants, hash-only device auth |
| **Transactional Deployment** | `runtime/internal/deployment`, `runtime/cmd/releasebundle` | Pinned-manifest `deploy preview` / `apply` / `status` / `rollback` / `uninstall`, `systemd --user` & `LaunchAgent` activation, supervised foreground fallback |
| **cgo-Free SQLite Engine** | `runtime/third_party/go-sqlite3` | Mechanically trimmed source fork of MIT-licensed `ncruces/go-sqlite3` v0.32.0 (zero cgo; reproducible Linux/macOS `amd64`/`arm64` binaries) |
| **Protocol & Threat Model** | [`SYNC-PROTOCOL.md`](SYNC-PROTOCOL.md), [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md), [`protocol/v1/`](protocol/v1/) | Frozen V1 HTTP, credential, cryptographic, retention, and recovery spec, OpenAPI schema, and byte-for-byte Swift/Go conformance vectors |

*Roadmap items intentionally excluded from V1 routes:* host-loss import, instance-secret rotation, and backup/restore commands (no unsupported endpoints are advertised).

---

## Verification, Cryptographic Conformance & Policy Gates

Every release build embeds an **encoded** (not cryptographically signed) build identity covering release version, source revision, exact Go patch toolchain, target build identity, protocol version, and storage schema; operators verify binary authenticity by matching the artifact SHA-256 digest against a pinned release manifest obtained through a trusted channel.

```sh
# Complete local verification suite:
# permissive license check, vendored SQLite integrity, KAT evidence, Go tests, and cross-OS cgo-free builds
make check

# Development cross-OS cgo-free build check (VERSION=dev, BUILD_ATTESTATION=dev).
# For attested release bundles and pinned manifests, run `make runtime-release-bundle-check`
# with the required release inputs documented in packaging/README.md.
make runtime-release-check

# On macOS, reproduce both independent Swift & Go cryptographic KAT implementations.
# Requires the exact reviewed OpenSSL 3.6.3 provider (via Homebrew openssl@3, or set
# JAT_OPENSSL_BIN to an explicit absolute path to that exact 3.6.3 binary; stock LibreSSL is rejected).
make kat
```

### Supply-Chain & Clean-Room Policy
- **Permissive-only allowlist:** Only `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, and `ISC` product/runtime dependencies and implementation inputs are permitted. Every Go module is recorded in [`DEPENDENCIES.json`](DEPENDENCIES.json), attributed in [`NOTICE`](NOTICE), and has its full license text archived under [`ThirdPartyLicenses/`](ThirdPartyLicenses/). CI-only GitHub Actions are inventoried in `DEPENDENCIES.json` and attributed in `NOTICE`, and are exempt from `ThirdPartyLicenses/` archiving because they are not redistributed. The fail-closed policy checker validates both the Go module graph and CI workflows.
- **Black-box interoperability boundary:** Unmodified stock `mosh`, `Dropbear`, and `tmux` binaries may be executed only as external, non-shipped black-box test targets—never read as implementation input, linked, or redistributed.
- **Canonical public decisions:** Server-relevant architectural decisions are projected into [`DECISIONS.md`](DECISIONS.md). Complete agent/clean-room guardrails live in [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md).

---

## Quick Start (Foreground Instance)

Build cgo-free binaries for Linux and macOS (`amd64` / `arm64`) into `dist/`, then choose the binary matching your host OS and architecture (for example `sshserver-linux-amd64` or `sshserver-darwin-arm64`) and a user-writable state directory:

```sh
# 1. Build cgo-free binaries into dist/
make runtime-release-check

# 2. Terminal 1 — initialize a private state directory and run the foreground loopback server
BIN=./dist/sshserver-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
STATE_DIR="$HOME/.local/state/sshserver"
"$BIN" init --state-dir "$STATE_DIR"
"$BIN" serve --state-dir "$STATE_DIR"
```

While `serve` remains running in Terminal 1, use a **second** verified, unlogged SSH session for health checks and enrollment:

```sh
# 3. Terminal 2 — from the same repo checkout (or using the absolute binary path),
#    verify loopback health and mint one enrollment bootstrap payload
cd /path/to/sshserver
BIN=./dist/sshserver-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
STATE_DIR="$HOME/.local/state/sshserver"
"$BIN" health --address 127.0.0.1:37421
"$BIN" enrollment create --format=json --state-dir "$STATE_DIR"
```

> **Security note (`SYNC-PROTOCOL.md` §5.2):** `enrollment create --format=json` prints both the five-minute single-use enrollment grant **and** the long-lived `instance_secret` to stdout. Deliver this JSON only to the enrolling client over a verified, unlogged SSH channel—never record it in terminal logs or paste it into diagnostics. For routine sync after enrollment, use the read-only `"$BIN" endpoint show --format=json --state-dir "$STATE_DIR"` command (an active managed deployment binary also supports the flagless `endpoint show --format=json` form).

Full deployment, service-unit rendering (`service render` / `service install`), and immutable release bundle details are in [`runtime/README.md`](runtime/README.md) and [`packaging/README.md`](packaging/README.md).

---

## Contributing & DCO

Every commit in a pull request must certify the Developer Certificate of Origin ([`DCO.md`](DCO.md)) via Git sign-off:

```sh
git commit -s
```

The pull-request DCO workflow rejects missing or mismatched `Signed-off-by` trailers. External contributors may reference a public GitHub issue in place of internal coordinator task IDs.

## License

Apache-2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
