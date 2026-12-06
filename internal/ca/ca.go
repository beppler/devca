// Package ca creates development certificate authorities and issues
// certificates signed by them.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// KeyAlgorithm identifies the public key algorithm used by a certificate
// authority and the certificates it issues.
type KeyAlgorithm int

const (
	// ECDSAP384 is ECDSA on the NIST P-384 curve.
	ECDSAP384 KeyAlgorithm = iota
	// ECDSAP521 is ECDSA on the NIST P-521 curve.
	ECDSAP521
	// MLDSA87 is ML-DSA-87 (FIPS 204), the post-quantum signature
	// algorithm of the NSA CNSA 2.0 suite.
	MLDSA87
)

// ParseKeyAlgorithm returns the key algorithm with the given name (p384,
// p521, or mldsa87, case insensitive).
func ParseKeyAlgorithm(name string) (KeyAlgorithm, error) {
	switch strings.ToLower(name) {
	case "p384":
		return ECDSAP384, nil
	case "p521":
		return ECDSAP521, nil
	case "mldsa87":
		return MLDSA87, nil
	default:
		return 0, fmt.Errorf("unsupported key algorithm: %s", name)
	}
}

// rootAuthorityValidity is how long the root certificate authority is valid:
// longer than subordinate authorities and leaf certificates (10 years).
const rootAuthorityValidity = time.Hour * 24 * 365 * 10

func NewCertificateAuthority(authorityName string, algorithm KeyAlgorithm, domains []string, networks []*net.IPNet) (*x509.Certificate, crypto.PrivateKey, error) {
	var (
		privateKey crypto.Signer
		err        error
	)

	switch algorithm {
	case ECDSAP384:
		privateKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case ECDSAP521:
		privateKey, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case MLDSA87:
		privateKey, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, nil, fmt.Errorf("unsupported key algorithm: %d", int(algorithm))
	}
	if err != nil {
		return nil, nil, fmt.Errorf("create CA private key: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: authorityName,
		},
		NotBefore:                   time.Now(),
		NotAfter:                    time.Now().Add(rootAuthorityValidity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                        true,
		MaxPathLen:                  1,
		BasicConstraintsValid:       true,
		PermittedDNSDomainsCritical: len(domains) > 0,
		PermittedDNSDomains:         domains,
		PermittedIPRanges:           networks,
		ExcludedIPRanges:            excludedNetworks(domains, networks),
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, privateKey.Public(), privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	return cert, privateKey, nil
}

// authorityValidity is how long subordinate certificate authorities are valid:
// longer than leaf certificates, shorter than the root authority (5 years).
const authorityValidity = time.Hour * 24 * 365 * 5

// IssueCertificateAuthority issues a subordinate certificate authority with
// the given name and name constraints, signed by the given certificate
// authority. The subordinate authority can issue certificates but not other
// authorities, and its constraints must be within the ones of the signing
// authority.
func IssueCertificateAuthority(caCertificate *x509.Certificate, caPrivateKey crypto.PrivateKey, authorityName string, domains []string, networks []*net.IPNet) (*x509.Certificate, crypto.PrivateKey, error) {
	authorityName = strings.TrimSpace(authorityName)
	if authorityName == "" {
		return nil, nil, fmt.Errorf("authority name should be provided")
	}

	if !caCertificate.IsCA {
		return nil, nil, fmt.Errorf("signer certificate is not a certificate authority")
	}

	if caCertificate.MaxPathLen == 0 && caCertificate.MaxPathLenZero {
		return nil, nil, fmt.Errorf("certificate authority cannot issue other certificate authorities")
	}

	if err := validateConstraints(caCertificate, domains, networks); err != nil {
		return nil, nil, err
	}

	template := x509.Certificate{
		Subject: pkix.Name{
			CommonName: authorityName,
		},
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: len(domains) > 0,
		PermittedDNSDomains:         domains,
		PermittedIPRanges:           networks,
		ExcludedIPRanges:            excludedNetworks(domains, networks),
	}

	return sign(caCertificate, caPrivateKey, &template, authorityValidity)
}
