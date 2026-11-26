package main

// EST nonces (draft-ietf-lamps-attestation-freshness): 32 random bytes,
// single use, with an expiry; a bounded number outstanding.
//
// The draft also requires the server to bind the nonce request and the CSR
// to one session (same TLS session or an HTTP cookie). Not done yet: the
// nonce is unpredictable and single-use and the token is signed by the
// device's IAK, so a nonce taken by someone else gives no valid evidence;
// the binding is a later step (design notes, section 4).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"
)

type nonceTable struct {
	mu     sync.Mutex
	ttl    time.Duration
	max    int
	issued map[string]time.Time
}

func newNonceTable(ttl time.Duration, max int) *nonceTable {
	return &nonceTable{ttl: ttl, max: max, issued: map[string]time.Time{}}
}

func (t *nonceTable) expire(now time.Time) {
	for k, exp := range t.issued {
		if now.After(exp) {
			delete(t.issued, k)
		}
	}
}

func (t *nonceTable) handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	n := make([]byte, 32)
	if _, err := rand.Read(n); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	now := time.Now()
	t.mu.Lock()
	t.expire(now)
	if len(t.issued) >= t.max {
		t.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	t.issued[hex.EncodeToString(n)] = now.Add(t.ttl)
	t.mu.Unlock()
	w.Header().Set("Content-Type", "application/est-attestation-freshness+json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"nonce":  base64.RawURLEncoding.EncodeToString(n),
		"expiry": int(t.ttl.Seconds()),
	})
	log.Printf("getnonce: %s... (expires in %s)", hex.EncodeToString(n[:8]), t.ttl)
}

// redeem consumes a nonce issued here and not yet expired.
func (t *nonceTable) redeem(n []byte) error {
	k := hex.EncodeToString(n)
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.issued[k]
	if !ok {
		return errors.New("not issued here, or already used (replay?)")
	}
	delete(t.issued, k)
	if now.After(exp) {
		return errors.New("expired")
	}
	return nil
}
