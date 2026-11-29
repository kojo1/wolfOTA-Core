// wolfOTA-Core EST server: globalsign/est with an issuance hook that
// appraises the attestation evidence in the CSR, and the nonce endpoint of
// draft-ietf-lamps-attestation-freshness.
//
//	GET  /.well-known/est/getnonce       {"nonce": base64url(32), "expiry": s}
//	POST /.well-known/est/simpleenroll   CSR with the AttestationBundle
//	POST /.well-known/est/simplereenroll the same, TLS client certificate
//
// /simpleenroll needs no credentials: the evidence is the authorization.
// The CSR is issued only if the evidence verifies (package verify), the
// nonce it answers was issued here, is unexpired and unused, and the CSR CN
// is the attested device id.
//
// /simplereenroll (design 10.7) is the pre-issuance for a staged update: the
// device authenticates with its current certificate, and the CSR is for the
// next key Dev_F1' that the DeviceID certified for the staged image, which
// must be a reference value. The previous certificate stays valid: the
// device keeps it until it confirms the update (revocation is not
// implemented here).
//
// Inputs (the manufacturer's records, /factory): devices/*.der (registered
// DeviceID certificates) and refvals*.json (firmware reference values).
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/globalsign/est"

	"wolfota-core/server/verify"
)

type estErr struct {
	status int
	msg    string
}

func (e estErr) StatusCode() int { return e.status }
func (e estErr) Error() string   { return e.msg }
func (e estErr) RetryAfter() int { return 0 }

type coreCA struct {
	cert     *x509.Certificate
	key      crypto.Signer
	validity time.Duration
	nonces   *nonceTable
	factory  string
}

func (c *coreCA) CACerts(ctx context.Context, aps string, r *http.Request) ([]*x509.Certificate, error) {
	return []*x509.Certificate{c.cert}, nil
}

func (c *coreCA) CSRAttrs(ctx context.Context, aps string, r *http.Request) (est.CSRAttrs, error) {
	return est.CSRAttrs{}, nil
}

func reject(status int, f string, a ...interface{}) error {
	msg := fmt.Sprintf(f, a...)
	log.Printf("enroll REJECTED: %s", msg)
	return estErr{status, msg}
}

func (c *coreCA) Enroll(ctx context.Context, csr *x509.CertificateRequest, aps string, r *http.Request) (*x509.Certificate, error) {
	res, where, err := c.appraise(csr)
	if err != nil {
		return nil, err
	}
	if res.Next != nil {
		return nil, reject(http.StatusForbidden, "%s: a staged image's key is enrolled through /simplereenroll",
			res.DeviceID)
	}
	log.Printf("evidence OK (%s): %s, wolfBoot %s..., image v%d %s... (%s), lifecycle 0x%x",
		where, res.DeviceID, res.Boot[:16], res.Version, res.Image[:16], res.Tag, res.Lifecycle)
	return c.issue(csr)
}

// appraise checks the CSR and its attestation evidence and redeems the nonce.
func (c *coreCA) appraise(csr *x509.CertificateRequest) (*verify.Result, string, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, "", reject(http.StatusBadRequest, "bad CSR signature")
	}
	bundle, where, err := attestationBundle(csr)
	if err != nil {
		return nil, "", reject(http.StatusForbidden, "%v", err)
	}
	refs, err := verify.LoadRefs(c.factory)
	if err != nil {
		return nil, "", reject(http.StatusInternalServerError, "reference values: %v", err)
	}
	reg, err := verify.LoadRegistry(filepath.Join(c.factory, "devices"))
	if err != nil {
		return nil, "", reject(http.StatusInternalServerError, "device registry: %v", err)
	}
	res, err := verify.Verify(bundle, csr.RawSubjectPublicKeyInfo, refs, reg)
	if err != nil {
		id := ""
		if res != nil {
			id = res.DeviceID + ": "
		}
		return nil, "", reject(http.StatusForbidden, "%sevidence: %v", id, err)
	}
	if err := c.nonces.redeem(res.Nonce); err != nil {
		return nil, "", reject(http.StatusForbidden, "%s: nonce %v", res.DeviceID, err)
	}
	if csr.Subject.CommonName != res.DeviceID {
		return nil, "", reject(http.StatusForbidden, "CN %q is not the attested device %s",
			csr.Subject.CommonName, res.DeviceID)
	}
	return res, where, nil
}

// The AttestationBundle: the PKCS#10 attribute id-aa-attestation (the
// draft), or an extension with the same OID in extensionRequest (what
// wolfSSL's CSR generator can produce today).
func attestationBundle(csr *x509.CertificateRequest) ([]byte, string, error) {
	if b, err := csrAttribute(csr.RawTBSCertificateRequest, verify.OIDAttestation); err == nil && b != nil {
		return b, "attribute", nil
	}
	for _, e := range csr.Extensions {
		if e.Id.Equal(verify.OIDAttestation) {
			return e.Value, "extensionRequest", nil
		}
	}
	return nil, "", errors.New("CSR carries no attestation evidence (id-aa-attestation)")
}

// csrAttribute returns the single value of an attribute of a
// CertificationRequestInfo, nil if absent.
func csrAttribute(tbs []byte, oid asn1.ObjectIdentifier) ([]byte, error) {
	var info struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue `asn1:"set"`
		} `asn1:"tag:0"`
	}
	if _, err := asn1.Unmarshal(tbs, &info); err != nil {
		return nil, err
	}
	for _, a := range info.Attributes {
		if a.Type.Equal(oid) {
			return a.Values.Bytes, nil // SET of one value: its DER
		}
	}
	return nil, nil
}

// Reenroll: the router has checked the TLS client certificate against the
// CA and that the CSR subject is the certificate's.
func (c *coreCA) Reenroll(ctx context.Context, old *x509.Certificate, csr *x509.CertificateRequest, aps string, r *http.Request) (*x509.Certificate, error) {
	res, where, err := c.appraise(csr)
	if err != nil {
		return nil, err
	}
	if old.Subject.CommonName != res.DeviceID {
		return nil, reject(http.StatusForbidden, "client certificate %q is not the attested device %s",
			old.Subject.CommonName, res.DeviceID)
	}
	if res.Next == nil {
		return nil, reject(http.StatusForbidden, "%s: /simplereenroll is for the key of a staged image",
			res.DeviceID)
	}
	log.Printf("pre-issuance evidence OK (%s): %s, running image v%d %s... (%s), "+
		"staged image v%d %s... (%s); previous certificate serial %x stays valid until the update is confirmed",
		where, res.DeviceID, res.Version, res.Image[:16], res.Tag,
		res.Next.Version, res.Next.Image[:16], res.Next.Tag, old.SerialNumber)
	return c.issue(csr)
}

func (c *coreCA) ServerKeyGen(ctx context.Context, csr *x509.CertificateRequest, aps string, r *http.Request) (*x509.Certificate, []byte, error) {
	return nil, nil, estErr{http.StatusNotImplemented, "serverkeygen not supported"}
}

func (c *coreCA) TPMEnroll(ctx context.Context, csr *x509.CertificateRequest, ekcerts []*x509.Certificate, ekPub, akPub []byte, aps string, r *http.Request) ([]byte, []byte, []byte, error) {
	return nil, nil, nil, estErr{http.StatusNotImplemented, "tpmenroll not supported"}
}

func (c *coreCA) issue(csr *x509.CertificateRequest) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		RawSubject:            csr.RawSubject, // /simplereenroll compares it byte for byte
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(c.validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	log.Printf("issued CN=%s serial=%x notAfter=%s", cert.Subject.CommonName, serial,
		cert.NotAfter.Format(time.RFC3339))
	return cert, nil
}

type stdLogger struct{}

func (stdLogger) Errorf(f string, v ...interface{}) { log.Printf("ERROR "+f, v...) }
func (stdLogger) Errorw(m string, kv ...interface{}) {
	log.Println(append([]interface{}{"ERROR", m}, kv...)...)
}
func (stdLogger) Infof(f string, v ...interface{})    {}
func (stdLogger) Infow(m string, kv ...interface{})   {}
func (l stdLogger) With(kv ...interface{}) est.Logger { return l }

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	pkiDir := env("PKI_DIR", "/pki")
	validity, err := time.ParseDuration(env("EST_CERT_VALIDITY", "720h"))
	if err != nil {
		log.Fatalf("EST_CERT_VALIDITY: %v", err)
	}
	p, err := loadOrCreatePKI(pkiDir, env("EST_HOST", "est.wolfota.test"), env("TRUST_DIR", "/trust"))
	if err != nil {
		log.Fatal(err)
	}
	ca := &coreCA{cert: p.caCert, key: p.caKey, validity: validity,
		nonces: newNonceTable(5*time.Minute, 1024), factory: env("FACTORY_DIR", "/factory")}

	router, err := est.NewRouter(&est.ServerConfig{
		CA:      ca,
		Logger:  stdLogger{},
		Timeout: 30 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/getnonce", ca.nonces.handler)
	mux.Handle("/", router)

	srv := &http.Server{
		Addr:    env("EST_LISTEN", ":8443"),
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{p.tls},
			// /simplereenroll: the device's current certificate (checked
			// against the CA by the router); /simpleenroll sends none
			ClientAuth: tls.RequestClientCert,
		},
	}
	log.Printf("wolfOTA-Core EST server on %s (CA %s)", srv.Addr, p.caCert.Subject)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
