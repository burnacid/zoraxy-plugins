package sign

import (
	"strconv"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	s := NewWithKey([]byte("k"))
	now := time.Unix(1_800_000_000, 0)
	ts := now.Unix()
	sig := s.Sign("App.Test", "GET", "/a?b=1", "ff", ts)
	tsS := strconv.FormatInt(ts, 10)

	if !s.Verify("app.test", "GET", "/a?b=1", "ff", tsS, sig, now) {
		t.Fatal("valid signature rejected (host must be case-insensitive)")
	}
	cases := map[string]func() bool{
		"other host":   func() bool { return s.Verify("evil.test", "GET", "/a?b=1", "ff", tsS, sig, now) },
		"other method": func() bool { return s.Verify("app.test", "POST", "/a?b=1", "ff", tsS, sig, now) },
		"other uri":    func() bool { return s.Verify("app.test", "GET", "/a?b=2", "ff", tsS, sig, now) },
		"other fp":     func() bool { return s.Verify("app.test", "GET", "/a?b=1", "fe", tsS, sig, now) },
		"expired":      func() bool { return s.Verify("app.test", "GET", "/a?b=1", "ff", tsS, sig, now.Add(31*time.Second)) },
		"future":       func() bool { return s.Verify("app.test", "GET", "/a?b=1", "ff", tsS, sig, now.Add(-31*time.Second)) },
		"bad ts":       func() bool { return s.Verify("app.test", "GET", "/a?b=1", "ff", "x", sig, now) },
		"empty sig":    func() bool { return s.Verify("app.test", "GET", "/a?b=1", "ff", tsS, "", now) },
		"garbage sig":  func() bool { return s.Verify("app.test", "GET", "/a?b=1", "ff", tsS, "zz", now) },
		"other key":    func() bool { return NewWithKey([]byte("k2")).Verify("app.test", "GET", "/a?b=1", "ff", tsS, sig, now) },
	}
	for name, f := range cases {
		if f() {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestNewKeysDiffer(t *testing.T) {
	a, _ := New()
	b, _ := New()
	if a.Sign("h", "GET", "/", "f", 1) == b.Sign("h", "GET", "/", "f", 1) {
		t.Fatal("two signers share a key")
	}
}
