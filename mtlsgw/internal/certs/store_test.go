package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writePair(t *testing.T, dir, name string, dns ...string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dns[0]},
		DNSNames:     dns,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
}

func TestSNISelection(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir, "a", "a.test")
	writePair(t, dir, "wild", "*.w.test")
	os.WriteFile(filepath.Join(dir, "orphan.pem"), []byte("junk"), 0o600)
	s := New(dir)

	cn := func(name string) string {
		c, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf.Subject.CommonName
	}
	if got := cn("A.test"); got != "a.test" {
		t.Errorf("exact: %s", got)
	}
	if got := cn("x.w.test"); got != "*.w.test" {
		t.Errorf("wildcard: %s", got)
	}
	if got := cn("x.y.w.test"); got != "mtlsgw fallback" {
		t.Errorf("wildcard must cover one label only: %s", got)
	}
	if got := cn(""); got != "mtlsgw fallback" {
		t.Errorf("fallback: %s", got)
	}
}
