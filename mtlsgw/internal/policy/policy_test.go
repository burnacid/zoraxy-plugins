package policy_test

import (
	"crypto/x509"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/pki"
	"zoraxy-plugins/mtlsgw/internal/policy"
)

func issue(t *testing.T, ca config.CA, cn, email, ou string) *x509.Certificate {
	t.Helper()
	_, p12, err := pki.Issue(ca, pki.IssueRequest{CN: cn, Email: email, OU: ou, Days: 30, Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	_, cert, _, err := pkcs12.DecodeChain(p12, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheck(t *testing.T) {
	caA, _ := pki.NewCA("A")
	caB, _ := pki.NewCA("B")
	cfg := &config.Config{
		CAs: []config.CA{caA, caB},
		Policies: []config.HostPolicy{
			{Host: "app.test", CAIDs: []string{caA.ID}},
			{Host: "*.corp.test", CAIDs: []string{caA.ID, caB.ID}, AllowEmail: []string{"*@corp.test"}, AllowOU: []string{"admins"}},
			{Host: "named.test", CAIDs: []string{caA.ID}, AllowCN: []string{"alice-*"}},
		},
	}
	alice := issue(t, caA, "alice-laptop", "alice@corp.test", "admins")
	bob := issue(t, caB, "bob", "bob@corp.test", "users")
	carol := issue(t, caB, "carol", "carol@corp.test", "Admins")
	now := time.Now()

	tests := []struct {
		name string
		host string
		cert *x509.Certificate
		ok   bool
	}{
		{"no cert", "app.test", nil, false},
		{"no policy", "other.test", alice, false},
		{"right CA", "app.test:8443", alice, true},
		{"wrong CA", "app.test", bob, false},
		{"wildcard + OU case-insensitive", "x.corp.test", carol, true},
		{"wildcard wrong OU", "x.corp.test", bob, false},
		{"wildcard does not match apex", "corp.test", alice, false},
		{"cn glob ok", "named.test", alice, true},
		{"cn glob reject", "named.test", issue(t, caA, "mallory", "", ""), false},
	}
	for _, tc := range tests {
		err := policy.Check(cfg, tc.host, tc.cert, nil, now)
		if (err == nil) != tc.ok {
			t.Errorf("%s: got err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}

	cfg.Revoked = append(cfg.Revoked, config.Revoked{Fingerprint: policy.Fingerprint(alice)})
	if policy.Check(cfg, "app.test", alice, nil, now) == nil {
		t.Error("revoked certificate accepted")
	}
	if policy.Check(cfg, "app.test", issue(t, caA, "x", "", ""), nil, now.AddDate(0, 0, 60)) == nil {
		t.Error("expired certificate accepted")
	}
}

func TestFindPolicyPrecedence(t *testing.T) {
	cfg := &config.Config{Policies: []config.HostPolicy{
		{Host: "*.test"}, {Host: "*.a.test"}, {Host: "x.a.test", Note: "exact"},
	}}
	if p := cfg.FindPolicy("X.A.TEST:443"); p == nil || p.Note != "exact" {
		t.Errorf("exact match should win, got %+v", p)
	}
	if p := cfg.FindPolicy("y.a.test"); p == nil || p.Host != "*.a.test" {
		t.Errorf("longest wildcard should win, got %+v", p)
	}
	if p := cfg.FindPolicy("test"); p != nil {
		t.Errorf("apex must not match wildcard, got %+v", p)
	}
}

func TestImportCARejectsLeaf(t *testing.T) {
	ca, _ := pki.NewCA("A")
	leaf := issue(t, ca, "x", "", "")
	if _, err := pki.ImportCA("", string(pemOf(leaf))); err == nil {
		t.Error("leaf certificate accepted as CA")
	}
	if _, err := pki.ImportCA("", ca.CertPEM); err != nil {
		t.Errorf("CA import failed: %v", err)
	}
}
