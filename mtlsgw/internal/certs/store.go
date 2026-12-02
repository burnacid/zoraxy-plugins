// Package certs serves the gateway's server certificates. It reads Zoraxy's
// own certificate store (<name>.pem + <name>.key) so ACME renewals done by
// Zoraxy are picked up automatically, and falls back to a self-signed cert.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type entry struct {
	cert  *tls.Certificate
	names []string
}

type Store struct {
	mu        sync.RWMutex
	dir       string
	entries   []entry
	lastScan  time.Time
	signature string // names + mtimes of the files, to detect changes
	fallback  *tls.Certificate
}

func New(dir string) *Store {
	s := &Store{dir: dir}
	s.fallback = selfSigned()
	s.reload(true)
	return s
}

// SetDir changes the directory and rescans.
func (s *Store) SetDir(dir string) {
	s.mu.Lock()
	s.dir = dir
	s.signature = ""
	s.mu.Unlock()
	s.reload(true)
}

// Names lists the hostnames of loaded certificates (for the UI).
func (s *Store) Names() []string {
	s.reload(false)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, e := range s.entries {
		out = append(out, e.names...)
	}
	return out
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *Store) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.reload(false)
	name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	s.mu.RLock()
	defer s.mu.RUnlock()
	var wildcard *tls.Certificate
	for _, e := range s.entries {
		for _, n := range e.names {
			if n == name {
				return e.cert, nil
			}
			if wildcard == nil && strings.HasPrefix(n, "*.") {
				if i := strings.Index(name, "."); i > 0 && name[i:] == n[1:] {
					wildcard = e.cert
				}
			}
		}
	}
	if wildcard != nil {
		return wildcard, nil
	}
	return s.fallback, nil
}

// reload rescans the directory at most every 30s, or when forced.
func (s *Store) reload(force bool) {
	s.mu.RLock()
	dir, last, sig := s.dir, s.lastScan, s.signature
	s.mu.RUnlock()
	if !force && time.Since(last) < 30*time.Second {
		return
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.pem"))
	var sb strings.Builder
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			sb.WriteString(f + st.ModTime().String() + ";")
		}
		if st, err := os.Stat(strings.TrimSuffix(f, ".pem") + ".key"); err == nil {
			sb.WriteString(st.ModTime().String() + ";")
		}
	}
	newSig := sb.String()
	if newSig == sig && !force {
		s.mu.Lock()
		s.lastScan = time.Now()
		s.mu.Unlock()
		return
	}
	var entries []entry
	for _, f := range files {
		keyFile := strings.TrimSuffix(f, ".pem") + ".key"
		c, err := tls.LoadX509KeyPair(f, keyFile)
		if err != nil {
			continue
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			continue
		}
		c.Leaf = leaf
		names := map[string]bool{}
		for _, n := range leaf.DNSNames {
			names[strings.ToLower(n)] = true
		}
		if leaf.Subject.CommonName != "" {
			names[strings.ToLower(leaf.Subject.CommonName)] = true
		}
		var list []string
		for n := range names {
			list = append(list, n)
		}
		cc := c
		entries = append(entries, entry{cert: &cc, names: list})
	}
	s.mu.Lock()
	s.entries = entries
	s.signature = newSig
	s.lastScan = time.Now()
	s.mu.Unlock()
	log.Printf("[certs] loaded %d server certificate(s) from %s", len(entries), dir)
}

func selfSigned() *tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "mtlsgw fallback"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
