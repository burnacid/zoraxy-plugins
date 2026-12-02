// Package sniff is the Router-plugin half: on hosts tagged with this plugin
// it lets a request continue only when it carries a valid gateway signature.
package sniff

import (
	"net"
	"net/http"
	"sync"
	"time"

	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/page"
	"zoraxy-plugins/mtlsgw/internal/sign"
)

// Decide returns allow=true when the request came through the gateway for
// this host and its certificate has not been revoked since.
func Decide(c *config.Config, s *sign.Signer, host, method, uri string, hdr http.Header, now time.Time) (allow bool, reason string) {
	host = config.NormalizeHost(host)
	if c.FindPolicy(host) == nil {
		return false, "no mTLS policy for this host (tagged hosts fail closed)"
	}
	sig := hdr.Get(sign.HeaderSig)
	if sig == "" {
		return false, "request did not come through the mTLS gateway"
	}
	fp := hdr.Get(sign.HeaderFP)
	if !s.Verify(host, method, uri, fp, hdr.Get(sign.HeaderTS), sig, now) {
		return false, "invalid or expired gateway signature"
	}
	if c.IsRevoked(fp) {
		return false, "certificate has been revoked"
	}
	return true, ""
}

// Handler keeps the deny reason of recent sniffs so the capture (deny) page
// can show it; Zoraxy links both calls with X-Zoraxy-RequestID.
type Handler struct {
	cfg    *config.Store
	signer *sign.Signer

	mu      sync.Mutex
	reasons map[string]reasonEntry
}

type reasonEntry struct {
	reason string
	host   string
	at     time.Time
}

func NewHandler(cfg *config.Store, s *sign.Signer) *Handler {
	return &Handler{cfg: cfg, signer: s, reasons: map[string]reasonEntry{}}
}

// Sniff returns true when the request must be captured (denied).
func (h *Handler) Sniff(requestID, host, method, uri string, hdr map[string][]string) (deny bool) {
	c := h.cfg.Get()
	allow, reason := Decide(&c, h.signer, host, method, uri, http.Header(hdr), time.Now())
	if allow {
		return false
	}
	h.mu.Lock()
	now := time.Now()
	for k, v := range h.reasons {
		if now.Sub(v.at) > time.Minute {
			delete(h.reasons, k)
		}
	}
	if requestID != "" && len(h.reasons) < 10000 {
		h.reasons[requestID] = reasonEntry{reason: reason, host: config.NormalizeHost(host), at: now}
	}
	h.mu.Unlock()
	return true
}

// ServeDeny renders the page for a captured request.
func (h *Handler) ServeDeny(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Zoraxy-RequestID")
	h.mu.Lock()
	e, ok := h.reasons[id]
	delete(h.reasons, id)
	h.mu.Unlock()

	host := e.host
	if !ok || host == "" {
		host = config.NormalizeHost(r.Host)
	}
	c := h.cfg.Get()
	d := page.Data{
		Status:  http.StatusForbidden,
		Title:   "Client certificate required",
		Message: "This site is protected with client certificates (mTLS) and must be opened through the secure gateway with your certificate installed:",
		Detail:  e.reason,
	}
	if suffix, ok := publicPort(c); ok && host != "" && host != "127.0.0.1" {
		d.Link = "https://" + host + suffix + "/"
	}
	page.Render(w, d)
}

// publicPort returns the ":port" suffix for links to the gateway ("" for 443).
func publicPort(c config.Config) (string, bool) {
	p := c.PublicPort
	if p == "" {
		_, p, _ = net.SplitHostPort(c.ListenAddr)
	}
	switch p {
	case "":
		return "", false
	case "443":
		return "", true
	}
	return ":" + p, true
}
