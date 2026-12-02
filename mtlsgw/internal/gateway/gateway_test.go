package gateway_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"zoraxy-plugins/mtlsgw/internal/certs"
	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/gateway"
	"zoraxy-plugins/mtlsgw/internal/pki"
	"zoraxy-plugins/mtlsgw/internal/policy"
	"zoraxy-plugins/mtlsgw/internal/sign"
	"zoraxy-plugins/mtlsgw/internal/sniff"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func clientCert(t *testing.T, ca config.CA, cn string) (tls.Certificate, *x509.Certificate) {
	_, p12, err := pki.Issue(ca, pki.IssueRequest{CN: cn, Days: 5, Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	key, leaf, _, err := pkcs12.DecodeChain(p12, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}, leaf
}

// The full loop: client -> gateway -> fake Zoraxy that runs the sniff decision.
func TestGatewayEndToEnd(t *testing.T) {
	store, err := config.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := sign.New()
	ca, _ := pki.NewCA("test")
	otherCA, _ := pki.NewCA("other")

	// fake Zoraxy: allows a request only when the plugin's sniff would skip it
	var seenSubject, seenFP string
	zoraxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := store.Get()
		allow, reason := sniff.Decide(&c, signer, r.Host, r.Method, r.RequestURI, r.Header, time.Now())
		if !allow {
			http.Error(w, "blocked: "+reason, http.StatusForbidden)
			return
		}
		seenSubject, seenFP = r.Header.Get(sign.HeaderSubject), r.Header.Get(sign.HeaderFP)
		fmt.Fprintf(w, "hello %s %s xff=%s", r.Host, r.RequestURI, r.Header.Get("X-Forwarded-For"))
	}))
	defer zoraxy.Close()

	gwAddr := freePort(t)
	err = store.Update(func(c *config.Config) error {
		c.ListenAddr = gwAddr
		c.Upstream = zoraxy.URL
		c.UpstreamInsecure = true
		c.CertsDir = t.TempDir()
		c.CAs = []config.CA{ca, otherCA}
		c.Policies = []config.HostPolicy{{Host: "app.test", CAIDs: []string{ca.ID}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cs := certs.New(store.Get().CertsDir)
	gw := gateway.New(store, cs, signer)
	gw.Apply(store.Get())
	store.OnChange(gw.Apply)
	defer gw.Stop()
	time.Sleep(100 * time.Millisecond)

	good, goodLeaf := clientCert(t, ca, "alice")
	bad, _ := clientCert(t, otherCA, "eve")

	do := func(cert *tls.Certificate, host, path string, hdr map[string]string) (int, string) {
		tc := &tls.Config{InsecureSkipVerify: true, ServerName: host}
		if cert != nil {
			tc.Certificates = []tls.Certificate{*cert}
		}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 5 * time.Second}
		req, _ := http.NewRequest("GET", "https://"+gwAddr+path, nil)
		req.Host = host + ":8443"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. valid cert -> reaches upstream, sniff allows it, port stripped from Host
	code, body := do(&good, "app.test", "/x/y?z=1&q=%20a", nil)
	if code != 200 || !strings.Contains(body, "hello app.test /x/y?z=1&q=%20a") {
		t.Fatalf("valid cert: %d %s", code, body)
	}
	if seenFP != policy.Fingerprint(goodLeaf) || !strings.Contains(seenSubject, "CN=alice") {
		t.Errorf("identity headers wrong: fp=%s subject=%s", seenFP, seenSubject)
	}
	if !strings.Contains(body, "xff=127.0.0.1") {
		t.Errorf("X-Forwarded-For missing: %s", body)
	}

	// 2. no cert -> 403 from gateway
	if code, _ := do(nil, "app.test", "/", nil); code != 403 {
		t.Errorf("no cert: got %d", code)
	}
	// 3. cert from untrusted (for this host) CA -> 403
	if code, _ := do(&bad, "app.test", "/", nil); code != 403 {
		t.Errorf("wrong CA: got %d", code)
	}
	// 3b. cert from a CA the gateway does not know at all -> 403 page, not a TLS error
	rogueCA, _ := pki.NewCA("rogue")
	rogue, _ := clientCert(t, rogueCA, "mallory")
	if code, body := do(&rogue, "app.test", "/", nil); code != 403 || !strings.Contains(body, "Client certificate required") {
		t.Errorf("unknown CA: got %d", code)
	}
	// 4. host without policy -> 403
	if code, _ := do(&good, "other.test", "/", nil); code != 403 {
		t.Errorf("no policy: got %d", code)
	}
	// 5. client-supplied X-Mtls-* headers are replaced by the gateway
	code, _ = do(&good, "app.test", "/", map[string]string{sign.HeaderFP: "deadbeef", sign.HeaderSubject: "CN=admin"})
	if code != 200 || seenFP != policy.Fingerprint(goodLeaf) || strings.Contains(seenSubject, "admin") {
		t.Errorf("spoofed headers leaked: %d fp=%s subject=%s", code, seenFP, seenSubject)
	}

	// 6. direct request to "Zoraxy" with forged headers -> blocked by sniff
	direct := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	req, _ := http.NewRequest("GET", zoraxy.URL+"/", nil)
	req.Host = "app.test"
	req.Header.Set(sign.HeaderFP, policy.Fingerprint(goodLeaf))
	req.Header.Set(sign.HeaderTS, fmt.Sprint(time.Now().Unix()))
	req.Header.Set(sign.HeaderSig, strings.Repeat("ab", 32))
	resp, err := direct.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("forged direct request: got %d", resp.StatusCode)
	}

	// 7. revocation takes effect immediately
	_ = store.Update(func(c *config.Config) error {
		c.Revoked = append(c.Revoked, config.Revoked{Fingerprint: policy.Fingerprint(goodLeaf)})
		return nil
	})
	if code, _ := do(&good, "app.test", "/", nil); code != 403 {
		t.Errorf("revoked: got %d", code)
	}

	// 8. changing the listen address restarts the listener
	newAddr := freePort(t)
	_ = store.Update(func(c *config.Config) error { c.ListenAddr = newAddr; return nil })
	time.Sleep(100 * time.Millisecond)
	if running, addr, e := gw.Status(); !running || addr != newAddr {
		t.Errorf("restart failed: running=%v addr=%s err=%s", running, addr, e)
	}
}
