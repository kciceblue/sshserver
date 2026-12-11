# sshserver — Encrypted Sync Server for Just Another Terminal

`sshserver` is an optional, single-user, **Apache-2.0-licensed Go sync server** designed to run on a Linux or macOS host explicitly trusted by the user. Normal SSH destinations remain strictly agentless and never run this service.

The server enforces a **zero-knowledge, loopback-only security boundary**: it binds exclusively to literal loopback addresses (`127.0.0.1` / `::1`), stores only opaque client-encrypted records (`XChaCha20-Poly1305`), performs zero vault cryptography, parses no private keys, and uses a fail-closed permissive-license supply chain.

---

## Architecture & Security Boundaries

```mermaid
flowchart LR
    C["Client Device<br/>(Client-Side Vault Crypto:<br/>XChaCha20-Poly1305)"] -->|"SSH Local Port Forward<br/>(Loopback Only)"| H["sshserver HTTP API<br/>(127.0.0.1 / ::1 Only)"]
    SSH["Verified SSH Session"] -->|"Owner-Only Unix Socket<br/>(enrollment create --format=json)"| S["Bootstrap & Endpoint Discovery<br/>(5-Min Single-Use Grant, Never in CLI Args/Env)"]
    H --> A["Hash-Only Auth Layer<br/>(Device Tokens + Grant Hashes)"]
    A --> DB["Opaque Record Store<br/>(cgo-Free Trimmed go-sqlite3<br/>+ Owner-Only 32B Instance Secret File)"]
    D["Transactional Deploy Engine<br/>(deploy preview -> SHA-256 -> apply / rollback)"] --> SVC["User Service Manager<br/>(systemd --user / LaunchAgent / Foreground)"]
```

### Hard Security Invariants
- **Loopback-only transport:** `init` and `serve` refuse non-loopback listeners, unsafe ownership, symlinks, hard links, and mixed partial installations. Clients reach the server over an authenticated SSH tunnel.
- **Zero-knowledge storage:** The server persists opaque client-encrypted envelopes and minimal sync metadata; plaintext device credentials are hashed before SQLite persistence, and the 32-byte instance secret resides in a separate owner-only regular file (never written to SQLite, CLI flags, environment variables, or service unit files).
- **Transactional, fail-closed deployment:** `deploy preview` emits deterministic canonical JSON without mutating the host; `deploy apply` and `deploy recover` require the exact SHA-256 of the preview bytes and re-verify the locked plan under `flock`-attested lifecycle/initialization leases before touching binaries or service units.

---

## Implemented V1 Runtime (`runtime/`)

The V1 loopback data plane and deployment engine are implemented under [`runtime/`](runtime/README.md) (~170 Go source and test files):

| Component | Package / Path | Scope |
|---|---|---|
| **HTTP API & Sync Plane** | `runtime/internal/api`, `runtime/internal/store` | Retry-safe opaque envelope & record persistence, snapshot reads, device listing, revocation, and token rotation |
| **Auth & SSH Bootstrap** | `runtime/internal/auth`, `runtime/internal/cli` | Owner-only Unix socket enrollment (`enrollment create`), 5-min single-use grants, hash-only device auth, `endpoint show` discovery |
| **Transactional Deployment** | `runtime/internal/deployment`, `runtime/cmd/releasebundle` | Pinned-manifest `deploy preview` / `apply` / `status` / `rollback` / `uninstall`, `systemd --user` & `LaunchAgent` activation, supervised foreground fallback |
| **cgo-Free SQLite Engine** | `runtime/third_party/go-sqlite3` | Mechanically trimmed source fork of MIT-licensed `ncruces/go-sqlite3` v0.32.0 (zero cgo; reproducible Linux/macOS `amd64`/`arm64` binaries) |
| **Protocol & Threat Model** | [`SYNC-PROTOCOL.md`](SYNC-PROTOCOL.md), [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md), [`protocol/v1/`](protocol/v1/) | Frozen V1 HTTP, credential, cryptographic, retention, and recovery spec, OpenAPI schema, and byte-for-byte Swift/Go conformance vectors |

*Roadmap items intentionally excluded from V1 routes:* host-loss import, instance-secret rotation, and backup/restore commands (no unsupported endpoints are advertised).

---

## Verification, Cryptographic Conformance & Policy Gates

Every release build embeds a signed build identity covering version, source revision, Go patch toolchain, target build identity, protocol version, and storage schema.

```sh
# Complete local verification suite:
# permissive license check, vendored SQLite integrity, KAT evidence, Go tests, and cross-OS cgo-free builds
make check

# Build cgo-free Linux & macOS (amd64 / arm64) release binaries
make runtime-release-check

# On macOS, reproduce both independent Swift & Go cryptographic KAT implementations
# (requires reviewed Homebrew openssl@3 3.6.3 or explicit JAT_OPENSSL_BIN; never stock LibreSSL)
make kat
```

### Supply-Chain & Clean-Room Policy
- **Permissive-only allowlist:** Only `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, and `ISC` product/runtime dependencies and implementation inputs are permitted. Every Go module and CI action is tracked in [`DEPENDENCIES.json`](DEPENDENCIES.json), attributed in [`NOTICE`](NOTICE), and archived under [`ThirdPartyLicenses/`](ThirdPartyLicenses/). The fail-closed policy checker validates both the Go module graph and CI workflows.
- **Black-box interoperability boundary:** Unmodified stock `mosh`, `Dropbear`, and `tmux` binaries may be executed only as external, non-shipped black-box test targets—never read as implementation input, linked, or redistributed.
- **Canonical public decisions:** Server-relevant architectural decisions are projected into [`DECISIONS.md`](DECISIONS.md). Complete agent/clean-room guardrails live in [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md).

---

## Quick Start (Foreground Instance)

```sh
# 1. Build cgo-free binaries into dist/
make runtime-release-check

# 2. Initialize protected state directory and start loopback server
./dist/sshserver-darwin-arm64 init --state-dir /absolute/private/state
./dist/sshserver-darwin-arm64 serve --state-dir /absolute/private/state
./dist/sshserver-darwin-arm64 health --address 127.0.0.1:37421

# 3. Over an authenticated SSH session, mint one single-use enrollment grant
./dist/sshserver-darwin-arm64 enrollment create \
  --format=json \
  --state-dir /absolute/private/state
```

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
