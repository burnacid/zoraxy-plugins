// Package policy decides whether a client certificate may access a host.
package policy

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"zoraxy-plugins/mtlsgw/internal/config"
)

// Fingerprint is the lowercase hex SHA-256 of the certificate DER.
func Fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// ParseCertPEM returns the first certificate in a PEM blob.
func ParseCertPEM(p string) (*x509.Certificate, error) {
	rest := []byte(p)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no certificate found in PEM")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

// Pool builds a cert pool from the given CAs (all CAs when ids is nil).
func Pool(cfg *config.Config, ids []string) *x509.CertPool {
	pool := x509.NewCertPool()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for _, ca := range cfg.CAs {
		if ids != nil && !want[ca.ID] {
			continue
		}
		if c, err := ParseCertPEM(ca.CertPEM); err == nil {
			pool.AddCert(c)
		}
	}
	return pool
}

// Check verifies cert (with optional intermediates) against the policy for
// host. It returns nil when access is allowed.
func Check(cfg *config.Config, host string, cert *x509.Certificate, intermediates []*x509.Certificate, now time.Time) error {
	if cert == nil {
		return errors.New("no client certificate presented")
	}
	pol := cfg.FindPolicy(host)
	if pol == nil {
		return fmt.Errorf("no mTLS policy configured for %s", config.NormalizeHost(host))
	}
	if len(pol.CAIDs) == 0 {
		return errors.New("policy has no trusted CA")
	}
	inter := x509.NewCertPool()
	for _, c := range intermediates {
		inter.AddCert(c)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:         Pool(cfg, pol.CAIDs),
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("certificate not trusted for this host: %w", err)
	}
	if cfg.IsRevoked(Fingerprint(cert)) {
		return errors.New("certificate has been revoked")
	}
	if len(pol.AllowCN) > 0 && !matchAny(pol.AllowCN, []string{cert.Subject.CommonName}) {
		return fmt.Errorf("common name %q not allowed", cert.Subject.CommonName)
	}
	if len(pol.AllowEmail) > 0 && !matchAny(pol.AllowEmail, cert.EmailAddresses) {
		return errors.New("certificate e-mail not allowed")
	}
	if len(pol.AllowOU) > 0 && !matchAny(pol.AllowOU, cert.Subject.OrganizationalUnit) {
		return errors.New("organizational unit not allowed")
	}
	return nil
}

// matchAny reports whether any value matches any pattern (case-insensitive,
// shell-style globs such as *@example.com).
func matchAny(patterns, values []string) bool {
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		for _, v := range values {
			v = strings.ToLower(v)
			if ok, err := path.Match(p, v); err == nil && ok {
				return true
			}
		}
	}
	return false
}
