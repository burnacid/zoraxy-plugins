// Package pki implements the optional internal CA: generate a CA and issue
// client certificates packaged as PKCS#12 (.p12) for browsers.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/policy"
)

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
}

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewCA creates a self-signed ECDSA P-256 CA valid for 10 years.
func NewCA(name string) (config.CA, error) {
	if strings.TrimSpace(name) == "" {
		return config.CA{}, errors.New("name required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return config.CA{}, err
	}
	sn, err := serial()
	if err != nil {
		return config.CA{}, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"mtlsgw"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return config.CA{}, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return config.CA{}, err
	}
	return config.CA{
		ID:      randomID(),
		Name:    name,
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})),
		Created: now,
	}, nil
}

// ImportCA wraps an external CA certificate (no key: cannot issue).
func ImportCA(name, certPEM string) (config.CA, error) {
	c, err := policy.ParseCertPEM(certPEM)
	if err != nil {
		return config.CA{}, err
	}
	if !c.IsCA {
		return config.CA{}, errors.New("certificate is not a CA (basicConstraints CA:FALSE)")
	}
	if strings.TrimSpace(name) == "" {
		name = c.Subject.CommonName
	}
	return config.CA{
		ID:      randomID(),
		Name:    name,
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
		Created: time.Now(),
	}, nil
}

type IssueRequest struct {
	CN       string
	Email    string
	OU       string
	Days     int
	Password string
	Legacy   bool // use legacy 3DES/RC2 PKCS#12 encryption for old macOS/Android keystores
}

// Issue creates a client certificate signed by ca and returns the record and
// the PKCS#12 bundle (key + cert + CA chain).
func Issue(ca config.CA, req IssueRequest) (config.Issued, []byte, error) {
	if ca.KeyPEM == "" {
		return config.Issued{}, nil, errors.New("this CA was imported without its private key and cannot issue certificates")
	}
	if strings.TrimSpace(req.CN) == "" {
		return config.Issued{}, nil, errors.New("common name required")
	}
	if req.Password == "" {
		return config.Issued{}, nil, errors.New("a password for the .p12 file is required")
	}
	if req.Days <= 0 {
		req.Days = 365
	}
	if req.Days > 3650 {
		return config.Issued{}, nil, errors.New("maximum validity is 3650 days")
	}
	caCert, err := policy.ParseCertPEM(ca.CertPEM)
	if err != nil {
		return config.Issued{}, nil, err
	}
	kb, _ := pem.Decode([]byte(ca.KeyPEM))
	if kb == nil {
		return config.Issued{}, nil, errors.New("invalid CA key")
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return config.Issued{}, nil, fmt.Errorf("parse CA key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return config.Issued{}, nil, err
	}
	sn, err := serial()
	if err != nil {
		return config.Issued{}, nil, err
	}
	now := time.Now()
	subj := pkix.Name{CommonName: strings.TrimSpace(req.CN)}
	if req.OU != "" {
		subj.OrganizationalUnit = []string{strings.TrimSpace(req.OU)}
	}
	tpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      subj,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, req.Days),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if req.Email != "" {
		tpl.EmailAddresses = []string{strings.TrimSpace(req.Email)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return config.Issued{}, nil, err
	}
	leaf, _ := x509.ParseCertificate(der)

	enc := pkcs12.Modern2023
	if req.Legacy {
		enc = pkcs12.LegacyDES
	}
	p12, err := enc.Encode(key, leaf, []*x509.Certificate{caCert}, req.Password)
	if err != nil {
		return config.Issued{}, nil, err
	}
	return config.Issued{
		Serial:      sn.Text(16),
		CAID:        ca.ID,
		CN:          subj.CommonName,
		Email:       req.Email,
		OU:          req.OU,
		Fingerprint: policy.Fingerprint(leaf),
		NotAfter:    leaf.NotAfter,
		Created:     now,
	}, p12, nil
}
