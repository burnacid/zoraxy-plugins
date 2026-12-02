// Package gateway is the public mTLS listener. It requires a client
// certificate, checks it against the host policy and forwards the request to
// Zoraxy with signed X-Mtls-* headers.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zoraxy-plugins/mtlsgw/internal/certs"
	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/page"
	"zoraxy-plugins/mtlsgw/internal/policy"
	"zoraxy-plugins/mtlsgw/internal/sign"
)

type Gateway struct {
	cfg    *config.Store
	certs  *certs.Store
	signer *sign.Signer

	pool atomic.Pointer[x509.CertPool]

	mu       sync.Mutex
	srv      *http.Server
	addr     string
	upstream string
	lastErr  string
	gen      int // bumps on every (re)configure; stops stale retry loops

	transports sync.Map // host -> *http.Transport
}

func New(cfg *config.Store, cs *certs.Store, s *sign.Signer) *Gateway {
	g := &Gateway{cfg: cfg, certs: cs, signer: s}
	return g
}

// Status reports the listener state for the UI.
func (g *Gateway) Status() (running bool, addr, lastErr string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.srv != nil, g.addr, g.lastErr
}

// Apply (re)configures the gateway from c, restarting the listener when the
// address changed.
func (g *Gateway) Apply(c config.Config) {
	g.pool.Store(policy.Pool(&c, nil))

	g.mu.Lock()
	defer g.mu.Unlock()
	if c.Upstream != g.upstream {
		g.upstream = c.Upstream
		g.resetTransports()
	}
	if g.srv != nil && g.addr == c.ListenAddr {
		return
	}
	g.stopLocked()
	g.gen++
	g.addr = c.ListenAddr
	g.lastErr = ""
	if c.ListenAddr == "" {
		g.lastErr = "gateway disabled (no listen address)"
		return
	}
	ln, err := net.Listen("tcp", c.ListenAddr)
	if err != nil {
		g.lastErr = err.Error()
		log.Printf("[gateway] cannot listen on %s: %v (retrying)", c.ListenAddr, err)
		g.gen++
		go g.retryListen(c.ListenAddr, g.gen)
		return
	}
	g.serveLocked(ln)
}

// retryListen keeps trying to bind addr, e.g. while a previous plugin
// instance is still shutting down. It gives up when the config changed.
func (g *Gateway) retryListen(addr string, gen int) {
	for {
		time.Sleep(2 * time.Second)
		g.mu.Lock()
		if g.gen != gen || g.srv != nil || g.addr != addr {
			g.mu.Unlock()
			return
		}
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			g.lastErr = ""
			g.serveLocked(ln)
			g.mu.Unlock()
			return
		}
		g.lastErr = err.Error()
		g.mu.Unlock()
	}
}

func (g *Gateway) serveLocked(ln net.Listener) {
	addr := g.addr
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			// RequestClientCert: the handshake still proves possession of
			// the private key, but chain/policy verification happens per
			// host in policy.Check, so a wrong certificate gets a readable
			// 403 page instead of a TLS alert. ClientCAs is only sent as
			// the "acceptable CAs" hint so browsers offer the right cert.
			return &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: g.certs.GetCertificate,
				ClientAuth:     tls.RequestClientCert,
				ClientCAs:      g.pool.Load(),
				NextProtos:     []string{"h2", "http/1.1"},
			}, nil
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
	srv := &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         tlsConf,
		ErrorLog:          log.New(&quietTLSLog{}, "", 0),
	}
	g.srv = srv
	go func() {
		log.Printf("[gateway] mTLS gateway listening on %s", addr)
		err := srv.Serve(tls.NewListener(ln, tlsConf))
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			g.mu.Lock()
			g.lastErr = err.Error()
			if g.srv == srv {
				g.srv = nil
			}
			g.mu.Unlock()
			log.Printf("[gateway] stopped: %v", err)
		}
	}()
}

func (g *Gateway) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gen++
	g.stopLocked()
}

func (g *Gateway) stopLocked() {
	if g.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = g.srv.Shutdown(ctx)
	g.srv = nil
}

func (g *Gateway) resetTransports() {
	g.transports.Range(func(k, v any) bool {
		v.(*http.Transport).CloseIdleConnections()
		g.transports.Delete(k)
		return true
	})
}

// transport returns a transport whose TLS SNI is the requested host, so
// Zoraxy selects the right certificate. Only hosts that passed the policy
// check get here, so the map stays bounded.
func (g *Gateway) transport(host string, insecure bool) *http.Transport {
	key := host + "|" + strconv.FormatBool(insecure)
	if t, ok := g.transports.Load(key); ok {
		return t.(*http.Transport)
	}
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{ServerName: host, InsecureSkipVerify: insecure},
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	actual, _ := g.transports.LoadOrStore(key, t)
	return actual.(*http.Transport)
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: 200}
	c := g.cfg.Get()
	host := config.NormalizeHost(r.Host)

	var leaf *x509.Certificate
	var inter []*x509.Certificate
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf = r.TLS.PeerCertificates[0]
		inter = r.TLS.PeerCertificates[1:]
	}
	subject := "-"
	if leaf != nil {
		subject = leaf.Subject.CommonName
	}
	defer func() {
		log.Printf("[gateway] %s %s %s %s cn=%q %d %s", clientIP(r), host, r.Method, r.URL.RequestURI(), subject, rec.status, time.Since(start).Round(time.Millisecond))
	}()

	if err := policy.Check(&c, host, leaf, inter, time.Now()); err != nil {
		msg := "This site requires a valid client certificate. Install your certificate in the browser (or select it when prompted) and reload the page."
		if leaf == nil {
			msg = "This site requires a client certificate, but your browser did not send one. Install your certificate and restart the browser, then try again."
		}
		page.Render(rec, page.Data{Status: http.StatusForbidden, Title: "Client certificate required", Message: msg, Detail: err.Error()})
		return
	}

	target, err := url.Parse(c.Upstream)
	if err != nil || target.Host == "" {
		page.Render(rec, page.Data{Status: http.StatusBadGateway, Title: "Gateway misconfigured", Message: "The upstream address of the mTLS gateway is invalid."})
		return
	}
	fp := policy.Fingerprint(leaf)
	email := strings.Join(leaf.EmailAddresses, ",")
	subj := sanitize(leaf.Subject.String())

	rp := &httputil.ReverseProxy{
		Transport: g.transport(host, c.UpstreamInsecure),
		Rewrite: func(pr *httputil.ProxyRequest) {
			for k := range pr.Out.Header {
				if strings.HasPrefix(http.CanonicalHeaderKey(k), sign.HeaderPrefix) {
					pr.Out.Header.Del(k)
				}
			}
			pr.SetURL(target)
			pr.Out.Host = host
			pr.SetXForwarded()
			ts := time.Now().Unix()
			uri := pr.Out.URL.RequestURI()
			pr.Out.Header.Set(sign.HeaderTS, strconv.FormatInt(ts, 10))
			pr.Out.Header.Set(sign.HeaderFP, fp)
			pr.Out.Header.Set(sign.HeaderSubject, subj)
			if email != "" {
				pr.Out.Header.Set(sign.HeaderEmail, sanitize(email))
			}
			pr.Out.Header.Set(sign.HeaderSig, g.signer.Sign(host, pr.Out.Method, uri, fp, ts))
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[gateway] upstream error for %s: %v", host, err)
			page.Render(w, page.Data{Status: http.StatusBadGateway, Title: "Upstream unavailable", Message: "The mTLS gateway could not reach Zoraxy.", Detail: err.Error()})
		},
	}
	rp.ServeHTTP(rec, r)
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach Flush/Hijack (WebSockets, SSE).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// quietTLSLog drops the noisy "TLS handshake error" lines caused by scanners
// and clients cancelling the certificate prompt.
type quietTLSLog struct{}

func (quietTLSLog) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		return len(p), nil
	}
	log.Print("[gateway] " + string(p))
	return len(p), nil
}
