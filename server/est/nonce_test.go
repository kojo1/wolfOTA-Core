package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func getNonce(t *testing.T, tab *nonceTable) []byte {
	w := httptest.NewRecorder()
	tab.handler(w, httptest.NewRequest("GET", "/.well-known/est/getnonce", nil))
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("getnonce: %d %v", w.Code, w.Header())
	}
	var r struct {
		Nonce  string `json:"nonce"`
		Expiry int    `json:"expiry"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	n, err := base64.RawURLEncoding.DecodeString(r.Nonce)
	if err != nil || len(n) != 32 {
		t.Fatalf("nonce %q: %v", r.Nonce, err)
	}
	return n
}

func TestNonceSingleUse(t *testing.T) {
	tab := newNonceTable(time.Minute, 4)
	n := getNonce(t, tab)
	if err := tab.redeem(n); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := tab.redeem(n); err == nil {
		t.Fatal("replayed nonce accepted")
	}
	if err := tab.redeem(make([]byte, 32)); err == nil {
		t.Fatal("nonce not issued here accepted")
	}
}

func TestNonceExpiry(t *testing.T) {
	tab := newNonceTable(time.Millisecond, 4)
	n := getNonce(t, tab)
	time.Sleep(5 * time.Millisecond)
	if err := tab.redeem(n); err == nil {
		t.Fatal("expired nonce accepted")
	}
}

func TestNonceBound(t *testing.T) {
	tab := newNonceTable(time.Minute, 2)
	getNonce(t, tab)
	getNonce(t, tab)
	w := httptest.NewRecorder()
	tab.handler(w, httptest.NewRequest("GET", "/.well-known/est/getnonce", nil))
	if w.Code != 503 {
		t.Fatalf("outstanding nonces not bounded: %d", w.Code)
	}
}
