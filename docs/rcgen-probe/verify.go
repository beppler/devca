// Verifies the rcgen probe certs against the probe CA using Go's crypto/x509.
// Usage: go run verify.go <dir>
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

func load(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func main() {
	dir := "out"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	ca, err := load(filepath.Join(dir, "ca.pem"))
	if err != nil {
		fmt.Println("FAIL: load ca:", err)
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	cases := map[string]struct {
		dns string
		ip  string
		ok  bool
	}{
		"ok-dns":       {dns: "web.internal.example", ok: true},
		"ok-subdomain": {dns: "a.web.internal.example", ok: true},
		"bad-dns":      {dns: "evil.example", ok: false},
		"bad-ip":       {ip: "10.10.1.5", ok: false},
		"ok-ip":        {ip: "10.20.1.5", ok: true},
	}

	failed := false
	for name, c := range cases {
		leaf, err := load(filepath.Join(dir, name+".pem"))
		if err != nil {
			fmt.Println("FAIL: load", name, err)
			failed = true
			continue
		}
		opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if c.dns != "" {
			opts.DNSName = c.dns
		}
		if c.ip != "" {
			opts.DNSName = c.ip // VerifyOptions has no IP field; IP SANs match when DNSName parses as an IP
		}
		_, err = leaf.Verify(opts)
		accepted := err == nil
		status := "PASS"
		if accepted != c.ok {
			status = "FAIL"
			failed = true
		}
		detail := "accepted"
		if err != nil {
			detail = "rejected: " + err.Error()
		}
		fmt.Printf("%s %s (%s)\n", status, name, detail)
	}
	if failed {
		os.Exit(1)
	}
}
