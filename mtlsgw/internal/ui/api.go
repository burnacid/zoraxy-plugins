// Package ui exposes the JSON API used by the embedded admin page. It is only
// reachable through Zoraxy's admin panel (/plugin.ui/<id>/), which handles
// login and CSRF; the plugin itself listens on 127.0.0.1 only.
package ui

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"zoraxy-plugins/mtlsgw/internal/certs"
	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/gateway"
	"zoraxy-plugins/mtlsgw/internal/pki"
	"zoraxy-plugins/mtlsgw/internal/policy"
)

type API struct {
	Cfg     *config.Store
	Gateway *gateway.Gateway
	Certs   *certs.Store
	Version string
}

func (a *API) Register(mux *http.ServeMux, prefix string) {
	h := func(path, method string, fn func(*http.Request) (any, error)) {
		mux.HandleFunc(prefix+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			res, err := fn(r)
			w.Header().Set("Cache-Control", "no-store")
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if res == nil {
				res = map[string]bool{"ok": true}
			}
			writeJSON(w, http.StatusOK, res)
		})
	}
	h("status", http.MethodGet, a.status)
	h("settings", http.MethodPost, a.saveSettings)
	h("cas", http.MethodGet, a.listCAs)
	h("ca/generate", http.MethodPost, a.generateCA)
	h("ca/import", http.MethodPost, a.importCA)
	h("ca/delete", http.MethodPost, a.deleteCA)
	h("clients", http.MethodGet, a.listClients)
	h("client/issue", http.MethodPost, a.issueClient)
	h("revoke", http.MethodPost, a.revoke)
	h("unrevoke", http.MethodPost, a.unrevoke)
	h("policies", http.MethodGet, a.listPolicies)
	h("policy/save", http.MethodPost, a.savePolicy)
	h("policy/delete", http.MethodPost, a.deletePolicy)
	mux.HandleFunc(prefix+"ca/download", a.downloadCA)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}

/* ---------- status & settings ---------- */

func (a *API) status(*http.Request) (any, error) {
	c := a.Cfg.Get()
	running, addr, lastErr := a.Gateway.Status()
	names := a.Certs.Names()
	sort.Strings(names)
	return map[string]any{
		"version":           a.Version,
		"running":           running,
		"listen":            addr,
		"error":             lastErr,
		"listen_addr":       c.ListenAddr,
		"upstream":          c.Upstream,
		"upstream_insecure": c.UpstreamInsecure,
		"certs_dir":         c.CertsDir,
		"public_port":       c.PublicPort,
		"server_certs":      names,
		"counts": map[string]int{
			"cas": len(c.CAs), "issued": len(c.Issued), "policies": len(c.Policies), "revoked": len(c.Revoked),
		},
	}, nil
}

func (a *API) saveSettings(r *http.Request) (any, error) {
	var in struct {
		ListenAddr       string `json:"listen_addr"`
		Upstream         string `json:"upstream"`
		UpstreamInsecure bool   `json:"upstream_insecure"`
		CertsDir         string `json:"certs_dir"`
		PublicPort       string `json:"public_port"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.ListenAddr = strings.TrimSpace(in.ListenAddr)
	if in.ListenAddr != "" {
		if _, _, err := net.SplitHostPort(in.ListenAddr); err != nil {
			return nil, fmt.Errorf("listen address must look like :8443 or 0.0.0.0:8443")
		}
	}
	u, err := url.Parse(strings.TrimSpace(in.Upstream))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("upstream must be an http(s) URL such as https://127.0.0.1:443")
	}
	in.PublicPort = strings.TrimPrefix(strings.TrimSpace(in.PublicPort), ":")
	if in.PublicPort != "" && !regexp.MustCompile(`^\d{1,5}$`).MatchString(in.PublicPort) {
		return nil, errors.New("public port must be a number")
	}
	err = a.Cfg.Update(func(c *config.Config) error {
		c.ListenAddr = in.ListenAddr
		c.Upstream = u.String()
		c.UpstreamInsecure = in.UpstreamInsecure
		c.CertsDir = strings.TrimSpace(in.CertsDir)
		c.PublicPort = in.PublicPort
		return nil
	})
	if err != nil {
		return nil, err
	}
	time.Sleep(200 * time.Millisecond) // let the listener (re)start before reporting
	return a.status(r)
}

/* ---------- CAs ---------- */

type caView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Subject     string    `json:"subject"`
	NotAfter    time.Time `json:"not_after"`
	CanIssue    bool      `json:"can_issue"`
	Fingerprint string    `json:"fingerprint"`
	UsedBy      []string  `json:"used_by"`
}

func (a *API) listCAs(*http.Request) (any, error) {
	c := a.Cfg.Get()
	out := []caView{}
	for _, ca := range c.CAs {
		v := caView{ID: ca.ID, Name: ca.Name, CanIssue: ca.KeyPEM != "", UsedBy: []string{}}
		if x, err := policy.ParseCertPEM(ca.CertPEM); err == nil {
			v.Subject = x.Subject.String()
			v.NotAfter = x.NotAfter
			v.Fingerprint = policy.Fingerprint(x)
		}
		for _, p := range c.Policies {
			for _, id := range p.CAIDs {
				if id == ca.ID {
					v.UsedBy = append(v.UsedBy, p.Host)
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (a *API) generateCA(r *http.Request) (any, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	ca, err := pki.NewCA(strings.TrimSpace(in.Name))
	if err != nil {
		return nil, err
	}
	return nil, a.Cfg.Update(func(c *config.Config) error { c.CAs = append(c.CAs, ca); return nil })
}

func (a *API) importCA(r *http.Request) (any, error) {
	var in struct {
		Name string `json:"name"`
		PEM  string `json:"pem"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	ca, err := pki.ImportCA(strings.TrimSpace(in.Name), in.PEM)
	if err != nil {
		return nil, err
	}
	return nil, a.Cfg.Update(func(c *config.Config) error {
		for _, e := range c.CAs {
			if e.CertPEM == ca.CertPEM {
				return errors.New("this CA is already trusted")
			}
		}
		c.CAs = append(c.CAs, ca)
		return nil
	})
}

func (a *API) deleteCA(r *http.Request) (any, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return nil, a.Cfg.Update(func(c *config.Config) error {
		for _, p := range c.Policies {
			for _, id := range p.CAIDs {
				if id == in.ID {
					return fmt.Errorf("CA is still used by the policy for %s", p.Host)
				}
			}
		}
		for i, ca := range c.CAs {
			if ca.ID == in.ID {
				c.CAs = append(c.CAs[:i], c.CAs[i+1:]...)
				return nil
			}
		}
		return errors.New("CA not found")
	})
}

func (a *API) downloadCA(w http.ResponseWriter, r *http.Request) {
	c := a.Cfg.Get()
	ca := c.FindCA(r.URL.Query().Get("id"))
	if ca == nil {
		http.NotFound(w, r)
		return
	}
	name := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(ca.Name, "_")
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`-ca.pem"`)
	_, _ = w.Write([]byte(ca.CertPEM))
}

/* ---------- client certificates ---------- */

type issuedView struct {
	config.Issued
	CAName  string `json:"ca_name"`
	Revoked bool   `json:"revoked"`
}

func (a *API) listClients(*http.Request) (any, error) {
	c := a.Cfg.Get()
	out := []issuedView{}
	for _, is := range c.Issued {
		v := issuedView{Issued: is, Revoked: c.IsRevoked(is.Fingerprint)}
		if ca := c.FindCA(is.CAID); ca != nil {
			v.CAName = ca.Name
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	revoked := c.Revoked
	if revoked == nil {
		revoked = []config.Revoked{} // encode as [] not null; the UI reads .length
	}
	return map[string]any{"issued": out, "revoked": revoked}, nil
}

func (a *API) issueClient(r *http.Request) (any, error) {
	var in struct {
		CAID     string `json:"ca_id"`
		CN       string `json:"cn"`
		Email    string `json:"email"`
		OU       string `json:"ou"`
		Days     int    `json:"days"`
		Password string `json:"password"`
		Legacy   bool   `json:"legacy"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c := a.Cfg.Get()
	ca := c.FindCA(in.CAID)
	if ca == nil {
		return nil, errors.New("CA not found")
	}
	rec, p12, err := pki.Issue(*ca, pki.IssueRequest{CN: in.CN, Email: in.Email, OU: in.OU, Days: in.Days, Password: in.Password, Legacy: in.Legacy})
	if err != nil {
		return nil, err
	}
	if err := a.Cfg.Update(func(c *config.Config) error { c.Issued = append(c.Issued, rec); return nil }); err != nil {
		return nil, err
	}
	fname := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(rec.CN, "_") + ".p12"
	return map[string]any{"p12": base64.StdEncoding.EncodeToString(p12), "filename": fname, "issued": rec}, nil
}

var hexFP = regexp.MustCompile(`^[0-9a-f]{64}$`)

func normFP(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer(":", "", " ", "").Replace(s)
}

func (a *API) revoke(r *http.Request) (any, error) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
		Note        string `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	fp := normFP(in.Fingerprint)
	if !hexFP.MatchString(fp) {
		return nil, errors.New("fingerprint must be a SHA-256 hex string (64 characters)")
	}
	return nil, a.Cfg.Update(func(c *config.Config) error {
		if c.IsRevoked(fp) {
			return nil
		}
		c.Revoked = append(c.Revoked, config.Revoked{Fingerprint: fp, Note: strings.TrimSpace(in.Note), At: time.Now()})
		return nil
	})
}

func (a *API) unrevoke(r *http.Request) (any, error) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	fp := normFP(in.Fingerprint)
	return nil, a.Cfg.Update(func(c *config.Config) error {
		out := c.Revoked[:0]
		for _, rv := range c.Revoked {
			if rv.Fingerprint != fp {
				out = append(out, rv)
			}
		}
		c.Revoked = out
		return nil
	})
}

/* ---------- host policies ---------- */

func (a *API) listPolicies(*http.Request) (any, error) {
	c := a.Cfg.Get()
	if c.Policies == nil {
		return []config.HostPolicy{}, nil
	}
	return c.Policies, nil
}

var hostRe = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

func cleanList(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (a *API) savePolicy(r *http.Request) (any, error) {
	var in struct {
		OriginalHost string            `json:"original_host"`
		Policy       config.HostPolicy `json:"policy"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	p := in.Policy
	p.Host = config.NormalizeHost(p.Host)
	if !hostRe.MatchString(p.Host) {
		return nil, errors.New("host must be a hostname like app.example.com or *.example.com")
	}
	p.AllowCN, p.AllowEmail, p.AllowOU, p.CAIDs = cleanList(p.AllowCN), cleanList(p.AllowEmail), cleanList(p.AllowOU), cleanList(p.CAIDs)
	if len(p.CAIDs) == 0 {
		return nil, errors.New("select at least one trusted CA")
	}
	orig := config.NormalizeHost(in.OriginalHost)
	return nil, a.Cfg.Update(func(c *config.Config) error {
		for _, id := range p.CAIDs {
			if c.FindCA(id) == nil {
				return errors.New("unknown CA selected")
			}
		}
		replaced := false
		for i := range c.Policies {
			h := c.Policies[i].Host
			if h == p.Host && h != orig {
				return fmt.Errorf("a policy for %s already exists", p.Host)
			}
		}
		for i := range c.Policies {
			if orig != "" && c.Policies[i].Host == orig {
				c.Policies[i] = p
				replaced = true
				break
			}
		}
		if !replaced {
			c.Policies = append(c.Policies, p)
		}
		return nil
	})
}

func (a *API) deletePolicy(r *http.Request) (any, error) {
	var in struct {
		Host string `json:"host"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	h := config.NormalizeHost(in.Host)
	return nil, a.Cfg.Update(func(c *config.Config) error {
		for i, p := range c.Policies {
			if p.Host == h {
				c.Policies = append(c.Policies[:i], c.Policies[i+1:]...)
				return nil
			}
		}
		return errors.New("policy not found")
	})
}
