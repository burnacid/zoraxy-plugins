// Package sign creates and verifies the HMAC that proves a request passed
// through the mTLS gateway. The key only lives in memory of this process:
// the gateway (signer) and the sniff handler (verifier) run in the same binary.
package sign

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Header names injected by the gateway. Anything with this prefix coming from
// a client is stripped before forwarding.
const (
	HeaderPrefix  = "X-Mtls-"
	HeaderTS      = "X-Mtls-Ts"
	HeaderFP      = "X-Mtls-Fp"
	HeaderSig     = "X-Mtls-Sig"
	HeaderSubject = "X-Mtls-Subject"
	HeaderEmail   = "X-Mtls-Email"
)

// MaxSkew is how old (or how far in the future) a signature may be.
const MaxSkew = 30 * time.Second

type Signer struct {
	key []byte
}

// New returns a signer with a fresh random 32 byte key.
func New() (*Signer, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return &Signer{key: k}, nil
}

// NewWithKey is meant for tests.
func NewWithKey(k []byte) *Signer { return &Signer{key: append([]byte(nil), k...)} }

func (s *Signer) mac(host, method, uri, fp string, ts int64) []byte {
	m := hmac.New(sha256.New, s.key)
	// Fields are joined with a separator that cannot appear in a host,
	// method, hex fingerprint or decimal timestamp. A URI may contain it,
	// but it is the only free-form field and it goes last.
	m.Write([]byte(strings.ToLower(host) + "\n" + method + "\n" + fp + "\n" + strconv.FormatInt(ts, 10) + "\n" + uri))
	return m.Sum(nil)
}

// Sign returns the hex signature.
func (s *Signer) Sign(host, method, uri, fp string, ts int64) string {
	return hex.EncodeToString(s.mac(host, method, uri, fp, ts))
}

// Verify checks the signature (constant time) and the timestamp window.
func (s *Signer) Verify(host, method, uri, fp, tsStr, sig string, now time.Time) bool {
	if sig == "" || fp == "" || tsStr == "" {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	d := now.Sub(time.Unix(ts, 0))
	if d > MaxSkew || d < -MaxSkew {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	return hmac.Equal(got, s.mac(host, method, uri, fp, ts))
}
