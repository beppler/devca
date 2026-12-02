# Go → Rust conversion plan

Branch: `rust-conversion` (isolated from `main` until cutover).

## Validated decisions

- **Library: `rcgen`** (validated, rcgen 0.14.10). The probe lives in-repo at
  `docs/rcgen-probe/` (Rust generator + `verify.go` checker, all cases PASS).
  It generated a CA with permitted DNS subtrees and excluded IP ranges; Go's
  `crypto/x509.Verify` trusted the chain and **enforced** both constraint types:
  - permitted DNS: `web.internal.example` accepted, `evil.example` rejected
    ("not permitted by any constraint"), subdomain matching works;
  - excluded IP: `10.10.1.5` rejected ("excluded by constraint 10.10.0.0/16").
- No OpenSSL fallback needed.
- Reference code: `docs/rcgen-probe/src/main.rs` (rcgen 0.14 API patterns:
  `KeyPair::generate()`, `CidrSubnet::from_addr_prefix`, `Issuer::from_params`,
  `params.signed_by(&leaf_key, &issuer)`, `"dns".try_into()` for `Ia5String`).

## Step 0 — Scaffold

- `cargo init` in-repo (binary crate `devca`); Go files stay until Step 3.
- Dependencies: `rcgen` (+ its `pem` feature), `clap` (replaces `go-arg`),
  `idna` (replaces `golang.org/x/net/idna` in `hostname`), a title-casing
  helper for `golang.org/x/text/cases`. Version string comes from clap
  (replaces `versioninfo`).

## Step 1 — Port leaf modules, Go tests as the spec

| Order | Go file | Notes |
|---|---|---|
| 1 | `pemfile` | pure I/O; rcgen `pem` feature |
| 2 | `filename` | pure logic, trivial |
| 3 | `hostname` | IDNA handling via the `idna` crate; port `hostname_test.go` faithfully |
| 4 | `constraints` | permitted/excluded DNS+IP validation logic (the *validation* side; the probe proved the *encoding* side). Port `constraints_test.go` faithfully |
| 5 | `ca` | use probe patterns |
| 6 | `issue`, `codesign` | domain logic, not CLI glue; port `issue_test.go` and `codesign_test.go` |
| 7 | `server` | NOT ported — dropped as agreed; only existed for backward compatibility |
| 8 | `devca.go` → `main.rs` | `clap` subcommands `init` / `issue` only; match flags, exit codes, error text |

## Step 2 — Acceptance test

Cross-language CLI check: run the Go binary and the Rust binary on the same
inputs, diff results (compare certs re-parsed by Go's x509, not raw bytes —
serial numbers/timestamps differ).

One-time manual gate, not committed as a test — Step 3 deletes the Go side it
needs.

## Step 3 — Cutover (single commit)

- Delete all `.go` files, `go.mod`, `go.sum`.
- Replace `.goreleaser.yaml` (it only builds Go; releases run through it) with
  a Rust build (build matrix or cargo-based release step).
- Update GitHub Actions workflow to build Rust; add a `cargo test` job.
- Update `AGENTS.md` tech stack and `CODEOWNERS` if they reference Go.
- Update README install/build instructions (`go install`, `go build`,
  GoReleaser sections).

## Non-goals (carried over from Go version)

- No CRL generation (`KeyUsageCRLSign` is set but no CRLs are produced).
- No Rfc822Name / DirectoryName name constraints.

## Open decisions

None currently. (`server` subcommand dropped — 2026-12-03.)
