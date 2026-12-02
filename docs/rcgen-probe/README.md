# rcgen probe

Scratch validation for the Go → Rust conversion: proves `rcgen` 0.14 encodes
name constraints (permitted DNS subtrees, excluded IP ranges) that Go's
`crypto/x509` enforces.

```sh
cargo run -- out
go run verify.go out
```

The `verify.go` cases are the spec: subdomains of a permitted subtree pass,
names outside it fail, IPs inside the excluded range fail, IPs outside pass.
