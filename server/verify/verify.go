// Package verify appraises the attestation evidence a wolfOTA-Core device
// puts in its CSR (draft-ietf-lamps-csr-attestation):
//
//	AttestationBundle ::= SEQUENCE {
//	  attestations SEQUENCE OF AttestationStatement,   -- { type, stmt }
//	  certs        SEQUENCE OF Certificate OPTIONAL }
//
// with one statement, the PSA attestation token (type OIDPSAToken, stmt an
// OCTET STRING with the COSE_Sign1), and the IAK and DeviceID certificates.
// For the next key of a staged update (pre-issuance, design 10.7) the
// bundle also carries its certificate from the DeviceID, with the staged
// image's TcbInfo: the CSR key is that certificate's, the token of the
// running image binds it, and the staged image must be a reference value.
//
// Checks: the DICE chain DeviceID (self-signed, registered) -> IAK ->
// token signature; the token challenge = nonce || SHA-256(CSR SPKI); the
// token's measurements agree with the TcbInfo of the DICE certificates and
// with the reference values.
package verify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/fxamacker/cbor/v2"
)

var (
	// id-aa-attestation { id-aa 59 } (formerly id-aa-evidence)
	OIDAttestation = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 59}
	// PSA attestation token statement type of wolfOTA-Core (UUID OID,
	// 1c7a94bd-bf19-468c-bd47-9b5f39bc1fcf); no registered OID exists yet
	OIDPSAToken = mustUUIDOID("37854860928605142238374153493122129871")

	oidTcbInfo = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1} // TCG DICE TcbInfo
	oidSHA384  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
)

// encoding/asn1 keeps arcs in int, too small for a UUID arc: compare the DER
func mustUUIDOID(dec string) []byte {
	n, ok := new(big.Int).SetString(dec, 10)
	if !ok {
		panic("uuid oid")
	}
	b128 := func(x *big.Int) []byte {
		var out []byte
		x = new(big.Int).Set(x)
		mask := big.NewInt(0x7f)
		for {
			out = append([]byte{byte(new(big.Int).And(x, mask).Int64())}, out...)
			x.Rsh(x, 7)
			if x.Sign() == 0 {
				break
			}
		}
		for i := 0; i < len(out)-1; i++ {
			out[i] |= 0x80
		}
		return out
	}
	body := append([]byte{105}, b128(n)...) // 2.25 -> 2*40+25
	return append([]byte{0x06, byte(len(body))}, body...)
}

// ESP256 (RFC 9864, used by wolfBoot) and ES256
const (
	coseAlgESP256 = -9
	coseAlgES256  = -7
)

// PSA attestation token claims (subset)
type psaClaims struct {
	Nonce        []byte        `cbor:"10,keyasint"`
	UEID         []byte        `cbor:"256,keyasint"`
	Lifecycle    uint64        `cbor:"2395,keyasint,omitempty"`
	SwComponents []swComponent `cbor:"2399,keyasint"`
}

type swComponent struct {
	MeasurementType string `cbor:"1,keyasint,omitempty"`
	Value           []byte `cbor:"2,keyasint"`
	SignerID        []byte `cbor:"5,keyasint,omitempty"`
	Description     string `cbor:"6,keyasint,omitempty"`
}

type fwid struct {
	HashAlg asn1.ObjectIdentifier
	Digest  []byte
}

type tcbInfo struct {
	Vendor  string `asn1:"optional,tag:0,utf8"`
	Model   string `asn1:"optional,tag:1,utf8"`
	Version string `asn1:"optional,tag:2,utf8"`
	SVN     int    `asn1:"optional,tag:3"`
	Layer   int    `asn1:"optional,tag:4"`
	Index   int    `asn1:"optional,tag:5"`
	FWIDs   []fwid `asn1:"optional,tag:6"`
}

// Refs are the reference values of the firmware (factory/refvals.json).
type Refs struct {
	Bootloader map[string]string `json:"bootloader"`
	Images     map[string]struct {
		Version int    `json:"version"`
		Tag     string `json:"tag"`
	} `json:"images"`
}

// Result of a successful appraisal.
type Result struct {
	DeviceID  string // "dev-" + 12 hex of SHA-256(DeviceID public point)
	Nonce     []byte // the server nonce the token answers
	Boot      string // wolfBoot measurement (hex)
	Image     string // boot image measurement (hex)
	Version   int
	Tag       string
	Lifecycle uint64
	Next      *Next // the CSR is for the key of a staged image
}

// Next is the staged image a pre-issuance is for.
type Next struct {
	Image   string // its measurement (hex)
	Version int
	Tag     string
}

// LoadRefs reads the reference values: refvals*.json in the factory
// directory (refvals.json of the sim, refvals-<board>.json of a hardware
// build), merged.
func LoadRefs(dir string) (Refs, error) {
	r := Refs{Bootloader: map[string]string{}}
	r.Images = map[string]struct {
		Version int    `json:"version"`
		Tag     string `json:"tag"`
	}{}
	files, err := filepath.Glob(filepath.Join(dir, "refvals*.json"))
	if err == nil && len(files) == 0 {
		err = fmt.Errorf("no refvals*.json in %s", dir)
	}
	for _, f := range files {
		var one Refs
		b, e := os.ReadFile(f)
		if e == nil {
			e = json.Unmarshal(b, &one)
		}
		if e != nil {
			return r, fmt.Errorf("%s: %v", f, e)
		}
		for k, v := range one.Bootloader {
			r.Bootloader[k] = v
		}
		for k, v := range one.Images {
			r.Images[k] = v
		}
	}
	return r, err
}

// LoadRegistry reads the registered DeviceID certificates (DER files) and
// returns their public points (hex).
func LoadRegistry(dir string) (map[string]bool, error) {
	reg := map[string]bool{}
	files, err := filepath.Glob(filepath.Join(dir, "*.der"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		pt, err := pointOf(c)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		reg[hex.EncodeToString(pt)] = true
	}
	return reg, nil
}

type statement struct {
	Type asn1.RawValue
	Stmt asn1.RawValue
}

type bundle struct {
	Attestations []statement
	Certs        []asn1.RawValue `asn1:"optional"`
}

// Verify appraises an AttestationBundle for a CSR with the given
// SubjectPublicKeyInfo.
func Verify(bundleDER, spki []byte, refs Refs, registry map[string]bool) (*Result, error) {
	var b bundle
	if rest, err := asn1.Unmarshal(bundleDER, &b); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed AttestationBundle")
	}
	var token []byte
	for _, s := range b.Attestations {
		if bytes.Equal(s.Type.FullBytes, OIDPSAToken) {
			if _, err := asn1.Unmarshal(s.Stmt.FullBytes, &token); err != nil {
				return nil, errors.New("PSA token statement is not an OCTET STRING")
			}
		}
	}
	if token == nil {
		return nil, errors.New("no PSA attestation token in the bundle")
	}

	// the DICE chain: a self-signed DeviceID and the IAK it issued (and
	// the next key's certificate of a pre-issuance)
	var devCert, iakCert, nextCert *x509.Certificate
	for _, raw := range b.Certs {
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("certificate in bundle: %v", err)
		}
		switch {
		case c.CheckSignatureFrom(c) == nil && c.IsCA:
			devCert = c
		case len(c.Subject.Organization) == 1 && c.Subject.Organization[0] == "wolfOTA Dev":
			nextCert = c
		default:
			iakCert = c
		}
	}
	if devCert == nil || iakCert == nil {
		return nil, errors.New("bundle lacks the DeviceID or IAK certificate")
	}
	if err := iakCert.CheckSignatureFrom(devCert); err != nil {
		return nil, fmt.Errorf("IAK certificate not issued by the DeviceID: %v", err)
	}
	devPt, err := pointOf(devCert)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(devPt)
	res := &Result{DeviceID: "dev-" + hex.EncodeToString(h[:6])}
	if !registry[hex.EncodeToString(devPt)] {
		return res, errors.New("DeviceID is not registered")
	}
	devTcb, err := certTcbInfo(devCert)
	if err != nil {
		return res, fmt.Errorf("DeviceID certificate: %v", err)
	}
	iakTcb, err := certTcbInfo(iakCert)
	if err != nil {
		return res, fmt.Errorf("IAK certificate: %v", err)
	}

	// the token, signed by the IAK
	iak, ok := iakCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return res, errors.New("IAK is not an EC key")
	}
	payload, err := verifySign1(token, iak)
	if err != nil {
		return res, err
	}
	var claims psaClaims
	if err := cbor.Unmarshal(payload, &claims); err != nil {
		return res, fmt.Errorf("token claims: %v", err)
	}
	res.Lifecycle = claims.Lifecycle

	// freshness and key binding: challenge = nonce || SHA-256(SPKI)
	if len(claims.Nonce) != 64 {
		return res, fmt.Errorf("token challenge is %d bytes, not nonce(32) || key hash(32)",
			len(claims.Nonce))
	}
	kh := sha256.Sum256(spki)
	if !bytes.Equal(claims.Nonce[32:], kh[:]) {
		return res, errors.New("token does not bind the CSR key")
	}
	res.Nonce = claims.Nonce[:32]

	// measurements: token (wolfBoot) == DICE certificates == reference values
	boot, okb := component(claims, "wolfboot")
	img, oki := component(claims, "boot-image")
	if !okb || !oki {
		return res, errors.New("token lacks the wolfBoot or boot image measurement")
	}
	if !bytes.Equal(boot.Value, measurement(devTcb)) {
		return res, errors.New("wolfBoot measurement in the token differs from the DeviceID certificate")
	}
	if !bytes.Equal(img.Value, measurement(iakTcb)) {
		return res, errors.New("image measurement in the token differs from the IAK certificate")
	}
	res.Boot, res.Image, res.Version = hex.EncodeToString(boot.Value),
		hex.EncodeToString(img.Value), iakTcb.SVN
	if _, ok := refs.Bootloader[res.Boot]; !ok {
		return res, fmt.Errorf("bootloader measurement %s... is not a reference value", res.Boot[:16])
	}
	ref, ok := refs.Images[res.Image]
	if !ok {
		return res, fmt.Errorf("image measurement %s... (v%d) is not a reference value",
			res.Image[:16], res.Version)
	}
	if ref.Version != res.Version {
		return res, fmt.Errorf("image is registered as v%d, the device reports v%d",
			ref.Version, res.Version)
	}
	res.Tag = ref.Tag
	if nextCert == nil {
		return res, nil
	}

	// pre-issuance: the CSR key is Dev_F1' of a staged, registered image
	if err := nextCert.CheckSignatureFrom(devCert); err != nil {
		return res, fmt.Errorf("next key certificate not issued by the DeviceID: %v", err)
	}
	if !bytes.Equal(nextCert.RawSubjectPublicKeyInfo, spki) {
		return res, errors.New("CSR key is not the next key the DeviceID certified")
	}
	nextTcb, err := certTcbInfo(nextCert)
	if err != nil {
		return res, fmt.Errorf("next key certificate: %v", err)
	}
	next := &Next{Image: hex.EncodeToString(measurement(nextTcb)), Version: nextTcb.SVN}
	nref, ok := refs.Images[next.Image]
	if !ok {
		return res, fmt.Errorf("staged image measurement %s... (v%d) is not a reference value",
			next.Image[:16], next.Version)
	}
	if nref.Version != next.Version {
		return res, fmt.Errorf("staged image is registered as v%d, the device reports v%d",
			nref.Version, next.Version)
	}
	if next.Version <= res.Version {
		return res, fmt.Errorf("staged image v%d is not newer than v%d", next.Version, res.Version)
	}
	next.Tag = nref.Tag
	res.Next = next
	return res, nil
}

func component(c psaClaims, desc string) (swComponent, bool) {
	for _, s := range c.SwComponents {
		if s.Description == desc {
			return s, true
		}
	}
	return swComponent{}, false
}

func measurement(t tcbInfo) []byte {
	for _, f := range t.FWIDs {
		if f.HashAlg.Equal(oidSHA384) {
			return f.Digest
		}
	}
	return nil
}

func certTcbInfo(c *x509.Certificate) (tcbInfo, error) {
	var t tcbInfo
	for _, e := range c.Extensions {
		if e.Id.Equal(oidTcbInfo) {
			if _, err := asn1.Unmarshal(e.Value, &t); err != nil {
				return t, err
			}
			if measurement(t) == nil {
				return t, errors.New("no SHA-384 FWID")
			}
			return t, nil
		}
	}
	return t, errors.New("no TCG DICE TcbInfo extension")
}

// verifySign1 checks an (un)tagged COSE_Sign1 with an ECDSA P-256 key and
// returns its payload.
func verifySign1(token []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	if len(token) > 0 && token[0] == 0xd2 { // tag 18
		token = token[1:]
	}
	var msg struct {
		_           struct{} `cbor:",toarray"`
		Protected   []byte
		Unprotected cbor.RawMessage
		Payload     []byte
		Signature   []byte
	}
	if err := cbor.Unmarshal(token, &msg); err != nil {
		return nil, fmt.Errorf("token is not a COSE_Sign1: %v", err)
	}
	var hdr map[int64]interface{}
	if err := cbor.Unmarshal(msg.Protected, &hdr); err != nil {
		return nil, fmt.Errorf("token protected header: %v", err)
	}
	alg, _ := hdr[1].(int64)
	if alg != coseAlgESP256 && alg != coseAlgES256 {
		return nil, fmt.Errorf("token algorithm %v not supported", hdr[1])
	}
	tbs, err := cbor.Marshal([]interface{}{"Signature1", msg.Protected, []byte{}, msg.Payload})
	if err != nil {
		return nil, err
	}
	if len(msg.Signature) != 64 {
		return nil, errors.New("token signature length")
	}
	digest := sha256.Sum256(tbs)
	r := new(big.Int).SetBytes(msg.Signature[:32])
	s := new(big.Int).SetBytes(msg.Signature[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, errors.New("token signature does not verify with the IAK")
	}
	return msg.Payload, nil
}

func pointOf(c *x509.Certificate) ([]byte, error) {
	pk, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an EC key")
	}
	ek, err := pk.ECDH()
	if err != nil {
		return nil, err
	}
	return ek.Bytes(), nil // uncompressed point
}
