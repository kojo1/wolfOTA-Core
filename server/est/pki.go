package main

// Test PKI of the sim (out of scope of wolfOTA-Core: a fixed test CA).
// Created on first start in PKI_DIR: one CA issuing the device certificates
// and the EST server's TLS certificate; its certificate is copied to
// TRUST_DIR as the device's trust anchor.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

type pki struct {
	caCert *x509.Certificate
	caKey  crypto.Signer
	tls    tls.Certificate
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func newKey(path string) (*ecdsa.PrivateKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return k, writePEM(path, "PRIVATE KEY", der, 0600)
}

func serial() *big.Int {
	s, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return s
}

func create(dir, host string) error {
	now := time.Now()
	caKey, err := newKey(filepath.Join(dir, "ca.key"))
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{Organization: []string{"wolfOTA-Core"}, CommonName: "wolfOTA-Core Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "ca.crt"), "CERTIFICATE", caDER, 0644); err != nil {
		return err
	}
	ca, _ := x509.ParseCertificate(caDER)
	estKey, err := newKey(filepath.Join(dir, "est.key"))
	if err != nil {
		return err
	}
	estTmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{Organization: []string{"wolfOTA-Core"}, CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	estDER, err := x509.CreateCertificate(rand.Reader, estTmpl, ca, &estKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	return writePEM(filepath.Join(dir, "est.crt"), "CERTIFICATE", estDER, 0644)
}

func loadOrCreatePKI(dir, host, trustDir string) (*pki, error) {
	if _, err := os.Stat(filepath.Join(dir, "ca.crt")); err != nil {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		if err := create(dir, host); err != nil {
			return nil, err
		}
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(caPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("PKI: bad PEM")
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("PKI: CA key is not a signer")
	}
	t, err := tls.LoadX509KeyPair(filepath.Join(dir, "est.crt"), filepath.Join(dir, "est.key"))
	if err != nil {
		return nil, err
	}
	if trustDir != "" {
		if err := os.MkdirAll(trustDir, 0755); err == nil {
			_ = os.WriteFile(filepath.Join(trustDir, "ca.crt"), caPEM, 0644)
		}
	}
	return &pki{caCert: caCert, caKey: signer, tls: t}, nil
}
