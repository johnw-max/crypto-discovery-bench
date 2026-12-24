// Package main implements an isolated synthetic estate node and its local observer.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const root = "/work/estate"
const limit = 2 << 20

var localAlias = regexp.MustCompile("^(publisher|receiver|edge|origin-[12]|node-[0-9]{2}|service-[0-9]{2})$")
var nativeID = regexp.MustCompile("^[A-Za-z0-9_.-]{1,64}$")
var serviceAlias = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,96}$")
var assetPath = regexp.MustCompile("^[A-Za-z0-9_./-]{1,180}$")
var fixtureDNS = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,90}\\.test$")

type asset struct {
	Path  string `json:"path"`
	Hash  string `json:"sha256"`
	Bytes []byte `json:"data,omitempty"`
}

// Source declarations and actual observations are separate from freshly
// generated Linux-runtime credentials. The case-scoped identities are
// relationship groups, never substitutes for observed fingerprints.
type sourceProfile struct {
	Schema              int               `json:"schema"`
	Branch              string            `json:"sourceBranch"`
	Case                string            `json:"sourceCase"`
	CertificateID       string            `json:"sourceCertificateID"`
	KeyIdentity         string            `json:"sourceKeyIdentity"`
	IssuerIdentity      string            `json:"sourceIssuerIdentity"`
	KeyAlgorithm        string            `json:"sourceKeyAlgorithm"`
	KeyBits             int               `json:"sourceKeyBits"`
	Curve               *string           `json:"sourceCurve"`
	IssuerAlgorithm     string            `json:"sourceIssuerKeyAlgorithm"`
	IssuerBits          int               `json:"sourceIssuerKeyBits"`
	IssuerCurve         *string           `json:"sourceIssuerCurve"`
	SelfSigned          bool              `json:"sourceSelfSigned"`
	Subject             string            `json:"sourceSubjectCN"`
	DNSNames            []string          `json:"sourceDNSNames"`
	SourceSPKI          *string           `json:"sourceSPKISHA256"`
	SourceIssuer        *string           `json:"sourceIssuerSHA256"`
	MinTLS              string            `json:"sourceConfiguredMinTLS"`
	MaxTLS              *string           `json:"sourceConfiguredMaxTLS"`
	ObservedTLS         *string           `json:"sourceObservedTLS"`
	ObservedCipher      *string           `json:"sourceObservedCipher"`
	ConfiguredGroup     *string           `json:"sourceConfiguredGroup"`
	GroupApplied        bool              `json:"sourceGroupAppliedByGenerator"`
	ObservedGroup       *string           `json:"sourceObservedGroup"`
	PublicDER           []byte            `json:"sourceCertificateDER,omitempty"`
	IssuerDER           []byte            `json:"sourceIssuerDER,omitempty"`
	CertificateEvidence map[string]string `json:"sourceCertificateEvidence"`
	IssuerEvidence      map[string]string `json:"sourceIssuerEvidence"`
	Provenance          map[string]any    `json:"provenance"`
}

type credential struct {
	Public            string  `json:"certificate,omitempty"`
	Authority         string  `json:"authority,omitempty"`
	Leaf              string  `json:"leafSHA256,omitempty"`
	SPKI              string  `json:"runtimeSPKISHA256,omitempty"`
	Issuer            string  `json:"runtimeIssuerSHA256,omitempty"`
	Signature         string  `json:"runtimeSignatureAlgorithm,omitempty"`
	SourceSPKIActual  *string `json:"sourceObservedSPKISHA256"`
	SourceSignature   *string `json:"sourceObservedSignatureAlgorithm"`
	PublicDERVerified bool    `json:"sourcePublicDERVerified"`
	IssuerDERVerified bool    `json:"sourceIssuerDERVerified"`
	// Synthetic private material only over the local operator's pipe from the
	// isolated observer to the assigned node. Never included in seed output,
	// saved phase state, evidence JSON, a prepared bundle or a scan target.
	SyntheticPrivateKey string `json:"syntheticPrivateKey,omitempty"`
}
type sourceEndpoint struct {
	Node string `json:"node"`
	DNS  string `json:"dns"`
	Port int    `json:"port"`
}
type endpoint struct {
	Alias          string          `json:"alias"`
	DNS            string          `json:"dns"`
	Port           int             `json:"port"`
	SourceLeaf     string          `json:"sourceLeaf"`
	SourceEndpoint *sourceEndpoint `json:"sourceEndpoint,omitempty"`
	Profile        *sourceProfile  `json:"sourceCryptoProfile,omitempty"`
	credential
}
type phase struct {
	Node      string     `json:"node"`
	Stage     int        `json:"stage"`
	Files     []asset    `json:"files"`
	Endpoints []endpoint `json:"endpoints"`
}
type request struct {
	Peer     string   `json:"peer"`
	Node     string   `json:"node"`
	Stage    int      `json:"stage"`
	Endpoint endpoint `json:"endpoint"`
	Manifest string   `json:"manifestSHA256"`
}
type report struct {
	Node     string `json:"node"`
	Stage    int    `json:"stage"`
	Alias    string `json:"alias"`
	Manifest string `json:"manifestSHA256"`
}

func require(condition bool, message string) {
	if !condition {
		panic(errors.New(message))
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func load(path string) []byte {
	raw, err := os.ReadFile(path)
	check(err)
	return raw
}

func save(path string, data []byte) { check(os.WriteFile(path, data, 0600)) }

func decode(reader io.Reader, out any) {
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	check(err)
	require(len(raw) <= limit, "estate input exceeds fixture size limit")
	check(json.Unmarshal(raw, out))
}

func encoded(value any) []byte {
	raw, err := json.Marshal(value)
	check(err)
	return raw
}

func output(value any) { check(json.NewEncoder(os.Stdout).Encode(value)) }

func stagePath(stage int) string { return filepath.Join(root, strconv.Itoa(stage)) }

func validAsset(value string) bool {
	if !assetPath.MatchString(value) || strings.HasPrefix(value, "/") {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func validEndpoint(item endpoint) bool {
	return serviceAlias.MatchString(item.Alias) && fixtureDNS.MatchString(item.DNS) &&
		item.Port >= 8501 && item.Port <= 8599 && len(item.SourceLeaf) == 64
}

func serialNumber() *big.Int {
	maximum := new(big.Int).Lsh(big.NewInt(1), 127)
	value, err := rand.Int(rand.Reader, maximum)
	check(err)
	return value.Add(value, big.NewInt(1))
}

func shape(key any) (string, int, string) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "EC", k.Curve.Params().BitSize, k.Curve.Params().Name
	}
	return "", 0, ""
}
func keyShape(key any, alg string, bits int) bool {
	a, b, _ := shape(key)
	return a == alg && b == bits
}
func supportedShape(alg string, bits int, curve *string) bool {
	if alg == "RSA" {
		return (bits == 2048 || bits == 3072) && curve == nil
	}
	return alg == "EC" && (bits == 256 || bits == 384) && curve != nil && *curve == fmt.Sprintf("P-%d", bits)
}
func keyPair(alg string, bits int) crypto.Signer {
	switch alg {
	case "RSA":
		require(bits == 2048 || bits == 3072, "unsupported RSA source key size")
		key, err := rsa.GenerateKey(rand.Reader, bits)
		check(err)
		return key
	case "EC":
		var curve elliptic.Curve
		switch bits {
		case 256:
			curve = elliptic.P256()
		case 384:
			curve = elliptic.P384()
		default:
			require(false, "unsupported EC source key size")
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		check(err)
		return key
	}
	panic(errors.New("unsupported synthetic key algorithm"))
}
func certText(data []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}))
}
func keyText(key crypto.Signer) string {
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	check(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}
func decodeKey(value string) crypto.Signer {
	block, tail := pem.Decode([]byte(value))
	require(block != nil && block.Type == "PRIVATE KEY" && len(bytes.TrimSpace(tail)) == 0, "invalid synthetic private credential")
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	check(err)
	signer, ok := parsed.(crypto.Signer)
	require(ok, "invalid synthetic key")
	return signer
}
func decodeCert(value string) *x509.Certificate {
	block, tail := pem.Decode([]byte(value))
	require(block != nil && block.Type == "CERTIFICATE" && len(bytes.TrimSpace(tail)) == 0, "invalid synthetic certificate")
	cert, err := x509.ParseCertificate(block.Bytes)
	check(err)
	return cert
}

var hexDigest = regexp.MustCompile("^[a-f0-9]{64}$")
var sourceCase = regexp.MustCompile("^[A-Z][0-9]{2}$")
var certDNS = regexp.MustCompile("^(\\*\\.)?[a-z0-9][a-z0-9.-]{0,90}\\.test$")

func ptr(s string) *string  { return &s }
func hashOK(p *string) bool { return p == nil || hexDigest.MatchString(*p) }
func version(v string) uint16 {
	switch v {
	case "TLSv1.2":
		return tls.VersionTLS12
	case "TLSv1.3":
		return tls.VersionTLS13
	}
	panic(errors.New("unknown source TLS version"))
}
func stringGroup(p *sourceProfile) []tls.CurveID {
	// The source generator explicitly did not apply the hybrid declaration.
	// A classical-only fallback makes this limitation visible rather than
	// inadvertently enabling a PQ group not measured by the source.
	if p.GroupApplied && p.ConfiguredGroup != nil {
		switch *p.ConfiguredGroup {
		case "X25519":
			return []tls.CurveID{tls.X25519}
		case "P-256", "secp256r1", "prime256v1":
			return []tls.CurveID{tls.CurveP256}
		}
		panic(errors.New("unsupported applied source group"))
	}
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
}
func sourceCipherSuite(value string) uint16 {
	return map[string]uint16{
		"ECDHE-RSA-AES128-GCM-SHA256":   tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		"ECDHE-RSA-AES256-GCM-SHA384":   tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		"ECDHE-ECDSA-AES128-GCM-SHA256": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		"ECDHE-ECDSA-AES256-GCM-SHA384": tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		"ECDHE-RSA-CHACHA20-POLY1305":   tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		"ECDHE-ECDSA-CHACHA20-POLY1305": tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	}[value]
}
func tlsProfile(p *sourceProfile) *tls.Config {
	require(p != nil, "missing source TLS profile")
	minimum := version(p.MinTLS)
	var maximum uint16
	if p.MaxTLS != nil {
		maximum = version(*p.MaxTLS)
	}
	if p.ObservedTLS != nil {
		minimum = version(*p.ObservedTLS)
		maximum = minimum
	}
	cfg := &tls.Config{MinVersion: minimum, MaxVersion: maximum, CurvePreferences: stringGroup(p)}
	if minimum == tls.VersionTLS12 && maximum == tls.VersionTLS12 && p.ObservedCipher != nil {
		if suite := sourceCipherSuite(*p.ObservedCipher); suite != 0 {
			cfg.CipherSuites = []uint16{suite}
		}
	}
	return cfg
}
func equalNames(x, y []string) bool {
	a, b := append([]string(nil), x...), append([]string(nil), y...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

type sourceProof struct {
	spki               *string
	signature          *string
	derVerified        bool
	issuerVerified     bool
	signatureAlgorithm x509.SignatureAlgorithm
}

func validateProfile(item endpoint) sourceProof {
	p := item.Profile
	require(validEndpoint(item) && hexDigest.MatchString(item.SourceLeaf) && p != nil && p.Schema == 1 &&
		sourceCase.MatchString(p.Case) && (p.Branch == "current" || p.Branch == "classic" || p.Branch == "merchant") &&
		p.CertificateID != "" && p.KeyIdentity != "" && p.IssuerIdentity != "",
		"unbound source TLS profile")
	require(supportedShape(p.KeyAlgorithm, p.KeyBits, p.Curve) && supportedShape(p.IssuerAlgorithm, p.IssuerBits, p.IssuerCurve) &&
		p.Subject != "" && len(p.DNSNames) > 0 && len(p.Provenance) > 0,
		"invalid source TLS certificate profile")
	names := map[string]bool{}
	for _, dns := range p.DNSNames {
		require(certDNS.MatchString(dns) && !names[dns], "invalid source TLS SAN")
		names[dns] = true
	}
	// Verify the declared SAN covers the actual listener even if no retained DER.
	require((&x509.Certificate{DNSNames: p.DNSNames}).VerifyHostname(item.DNS) == nil, "source TLS SAN does not cover scoped listener")
	require(hashOK(p.SourceSPKI) && hashOK(p.SourceIssuer) && p.ObservedGroup == nil, "unexpected or invented source cryptographic observation")
	if p.SelfSigned {
		require(p.SourceIssuer != nil && *p.SourceIssuer == item.SourceLeaf && p.KeyAlgorithm == p.IssuerAlgorithm && p.KeyBits == p.IssuerBits, "source self-signed anchor mismatch")
	}
	min := version(p.MinTLS)
	var max uint16
	if p.MaxTLS != nil {
		max = version(*p.MaxTLS)
		require(min <= max, "source TLS version order")
	}
	if p.ObservedTLS != nil {
		v := version(*p.ObservedTLS)
		require(v >= min && (max == 0 || v <= max) && p.ObservedCipher != nil && *p.ObservedCipher != "", "source TLS handshake contradicted configuration")
	} else {
		require(p.ObservedCipher == nil, "cipher without source handshake")
	}
	if p.ConfiguredGroup != nil {
		switch *p.ConfiguredGroup {
		case "X25519", "P-256", "prime256v1", "secp256r1":
			require(p.GroupApplied, "source configured classical group not applied")
		case "X25519MLKEM768":
			require(!p.GroupApplied, "source hybrid group not applied by generator")
		default:
			require(false, "unknown source group")
		}
	} else {
		require(!p.GroupApplied, "missing source group")
	}
	proof := sourceProof{spki: p.SourceSPKI}
	var source, authority *x509.Certificate
	if len(p.PublicDER) > 0 {
		require(len(p.CertificateEvidence) > 0 && digest(p.PublicDER) == item.SourceLeaf, "retained source certificate does not match observed leaf")
		var err error
		source, err = x509.ParseCertificate(p.PublicDER)
		check(err)
		require(!source.IsCA && keyShape(source.PublicKey, p.KeyAlgorithm, p.KeyBits) && source.Subject.CommonName == p.Subject &&
			equalNames(source.DNSNames, p.DNSNames), "retained source leaf contradicted configured profile")
		require(source.VerifyHostname(item.DNS) == nil, "retained source leaf SAN mismatch")
		observedSPKI := digest(source.RawSubjectPublicKeyInfo)
		require(p.SourceSPKI == nil || *p.SourceSPKI == observedSPKI, "retained source SPKI mismatch")
		proof.spki = ptr(observedSPKI)
		actualSelf := bytes.Equal(source.RawIssuer, source.RawSubject) && source.CheckSignature(source.SignatureAlgorithm, source.RawTBSCertificate, source.Signature) == nil
		require(actualSelf == p.SelfSigned, "retained source self-signed relation mismatch")
		proof.derVerified = true
		proof.signature = ptr(source.SignatureAlgorithm.String())
		proof.signatureAlgorithm = source.SignatureAlgorithm
	} else {
		require(len(p.CertificateEvidence) == 0, "source certificate evidence lacks DER")
	}
	if len(p.IssuerDER) > 0 {
		require(len(p.IssuerEvidence) > 0 && p.SourceIssuer != nil && digest(p.IssuerDER) == *p.SourceIssuer, "retained source issuer fingerprint mismatch")
		var err error
		authority, err = x509.ParseCertificate(p.IssuerDER)
		check(err)
		require(keyShape(authority.PublicKey, p.IssuerAlgorithm, p.IssuerBits), "retained source issuer contradicted key profile")
		if p.SelfSigned {
			require(digest(authority.Raw) == item.SourceLeaf, "retained self-signed source anchor mismatch")
		} else {
			require(authority.IsCA, "retained issuer not CA")
		}
		if source != nil && !p.SelfSigned {
			check(source.CheckSignatureFrom(authority))
			require(bytes.Equal(source.RawIssuer, authority.RawSubject), "source issuer DN mismatch")
		}
		proof.issuerVerified = true
	} else {
		require(len(p.IssuerEvidence) == 0, "source issuer evidence lacks DER")
	}
	return proof
}
func relate(dir, kind, identity string, source *string) {
	if source == nil {
		return
	}
	// When both configured groups and observed fingerprints exist, refuse to
	// generate an inconsistent equivalence relation between them.
	idpath := filepath.Join(dir, kind+"-identity-"+digest([]byte(identity)))
	hashpath := filepath.Join(dir, kind+"-source-"+*source)
	for _, pair := range [][2]string{{idpath, *source}, {hashpath, identity}} {
		if raw, err := os.ReadFile(pair[0]); err == nil {
			require(string(raw) == pair[1], "source credential relationship contradiction")
		} else {
			require(errors.Is(err, os.ErrNotExist), "source relation cache read failed")
			save(pair[0], []byte(pair[1]))
		}
	}
}
func reusableKey(dir, identity, algorithm string, bits int) crypto.Signer {
	path := filepath.Join(dir, "key-"+digest([]byte(identity))+".key")
	if raw, err := os.ReadFile(path); err == nil {
		key := decodeKey(string(raw))
		require(keyShape(key.Public(), algorithm, bits), "synthetic key identity profile changed")
		return key
	} else {
		require(errors.Is(err, os.ErrNotExist), "synthetic key cache read failed")
	}
	key := keyPair(algorithm, bits)
	save(path, []byte(keyText(key)))
	return key
}
func reusableAuthority(dir, identity string, p *sourceProfile) (*x509.Certificate, crypto.Signer) {
	key := reusableKey(dir, "authority:"+identity, p.IssuerAlgorithm, p.IssuerBits)
	path := filepath.Join(dir, "issuer-"+digest([]byte(identity))+".pem")
	if raw, err := os.ReadFile(path); err == nil {
		cert := decodeCert(string(raw))
		require(cert.IsCA && keyShape(cert.PublicKey, p.IssuerAlgorithm, p.IssuerBits), "synthetic issuer identity profile changed")
		k, err := x509.MarshalPKIXPublicKey(key.Public())
		check(err)
		require(bytes.Equal(k, cert.RawSubjectPublicKeyInfo), "synthetic issuer key differs")
		return cert, key
	} else {
		require(errors.Is(err, os.ErrNotExist), "synthetic issuer cache read failed")
	}
	now := time.Now()
	rootSpec := &x509.Certificate{SerialNumber: serialNumber(), Subject: pkix.Name{CommonName: "Synthetic estate authority " + digest([]byte(identity))[:16]},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(8 * time.Hour), BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	raw, err := x509.CreateCertificate(rand.Reader, rootSpec, rootSpec, key.Public(), key)
	check(err)
	cert, err := x509.ParseCertificate(raw)
	check(err)
	save(path, []byte(certText(raw)))
	return cert, key
}

type cachedCredential struct {
	IdentitySHA256 string     `json:"identitySHA256"`
	Credential     credential `json:"credential"`
}

func sameSourceProof(c credential, proof sourceProof) bool {
	return bytes.Equal(encoded(c.SourceSPKIActual), encoded(proof.spki)) && bytes.Equal(encoded(c.SourceSignature), encoded(proof.signature)) &&
		c.PublicDERVerified == proof.derVerified && c.IssuerDERVerified == proof.issuerVerified
}
func validateSynthetic(item endpoint, c credential, proof sourceProof) {
	p := item.Profile
	pair, err := tls.X509KeyPair([]byte(c.Public), []byte(c.SyntheticPrivateKey))
	check(err)
	require(len(pair.Certificate) == 1, "synthetic leaf chain length")
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	check(err)
	require(digest(leaf.Raw) == c.Leaf && digest(leaf.RawSubjectPublicKeyInfo) == c.SPKI &&
		keyShape(leaf.PublicKey, p.KeyAlgorithm, p.KeyBits) && equalNames(leaf.DNSNames, p.DNSNames) &&
		leaf.Subject.CommonName == p.Subject && leaf.SignatureAlgorithm.String() == c.Signature && sameSourceProof(c, proof),
		"synthetic leaf differs from source-bound profile")
	if proof.signature != nil {
		require(c.Signature == *proof.signature, "synthetic signature differs from retained source leaf")
	}
	anchor := decodeCert(c.Authority)
	require(digest(anchor.Raw) == c.Issuer && keyShape(anchor.PublicKey, p.IssuerAlgorithm, p.IssuerBits), "synthetic issuer profile mismatch")
	if p.SelfSigned {
		require(bytes.Equal(anchor.Raw, leaf.Raw), "synthetic self-signed anchor differs")
	} else {
		check(leaf.CheckSignatureFrom(anchor))
		require(bytes.Equal(leaf.RawIssuer, anchor.RawSubject), "synthetic issuer relation mismatch")
	}
	pool := x509.NewCertPool()
	pool.AddCert(anchor)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: item.DNS})
	check(err)
}
func makeCredential(item endpoint, dir string) credential {
	proof := validateProfile(item)
	p := item.Profile
	relate(dir, "spki", p.KeyIdentity, proof.spki)
	relate(dir, "issuer", p.IssuerIdentity, p.SourceIssuer)
	identity := digest(encoded(map[string]any{
		"case": p.Case, "leaf": item.SourceLeaf, "key": p.KeyIdentity, "issuer": p.IssuerIdentity,
		"alg": p.KeyAlgorithm, "bits": p.KeyBits, "issuerAlg": p.IssuerAlgorithm, "issuerBits": p.IssuerBits,
		"self": p.SelfSigned, "subject": p.Subject, "dns": p.DNSNames, "sourceSignature": proof.signature, "sourceSpki": proof.spki,
	}))
	path := filepath.Join(dir, "leaf-"+item.SourceLeaf)
	if raw, err := os.ReadFile(path + ".json"); err == nil {
		var prior cachedCredential
		decode(bytes.NewReader(raw), &prior)
		require(prior.IdentitySHA256 == identity && prior.Credential.SyntheticPrivateKey == "", "source leaf relation changed")
		prior.Credential.SyntheticPrivateKey = string(load(path + ".key"))
		validateSynthetic(item, prior.Credential, proof)
		return prior.Credential
	} else {
		require(errors.Is(err, os.ErrNotExist), "synthetic leaf cache read failed")
	}
	key := reusableKey(dir, "leaf:"+p.KeyIdentity, p.KeyAlgorithm, p.KeyBits)
	now := time.Now()
	leafSpec := &x509.Certificate{SerialNumber: serialNumber(), Subject: pkix.Name{CommonName: p.Subject},
		DNSNames: p.DNSNames, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(4 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: proof.signatureAlgorithm}
	var issuer *x509.Certificate
	var issuerKey crypto.Signer
	if p.SelfSigned {
		issuer = leafSpec
		issuerKey = key
	} else {
		issuer, issuerKey = reusableAuthority(dir, p.IssuerIdentity, p)
	}
	raw, err := x509.CreateCertificate(rand.Reader, leafSpec, issuer, key.Public(), issuerKey)
	check(err)
	leaf, err := x509.ParseCertificate(raw)
	check(err)
	if p.SelfSigned {
		issuer = leaf
	}
	c := credential{Public: certText(raw), Authority: certText(issuer.Raw), Leaf: digest(raw),
		SPKI: digest(leaf.RawSubjectPublicKeyInfo), Issuer: digest(issuer.Raw), Signature: leaf.SignatureAlgorithm.String(),
		SourceSPKIActual: proof.spki, SourceSignature: proof.signature, PublicDERVerified: proof.derVerified, IssuerDERVerified: proof.issuerVerified,
		SyntheticPrivateKey: keyText(key)}
	validateSynthetic(item, c, proof)
	save(path+".key", []byte(c.SyntheticPrivateKey))
	persisted := c
	persisted.SyntheticPrivateKey = ""
	save(path+".json", encoded(cachedCredential{identity, persisted}))
	return c
}
func credentials() {
	// The observer owns a single ephemeral case registry for both rounds. It
	// has no network listener. Return only freshly generated credentials via
	// local Docker exec stdout to the trusted orchestrator, never as evidence.
	var items []endpoint
	decode(os.Stdin, &items)
	require(len(items) > 0, "unexpected source TLS endpoint material count")
	require(items[0].Profile != nil && sourceCase.MatchString(items[0].Profile.Case), "invalid source TLS case")
	dir := filepath.Join(root, "certificate-registry")
	check(os.MkdirAll(dir, 0700))
	owner := filepath.Join(dir, "case")
	if raw, err := os.ReadFile(owner); err == nil {
		require(string(raw) == items[0].Profile.Case, "observer TLS registry belongs to another case")
	} else {
		require(errors.Is(err, os.ErrNotExist), "TLS registry owner unavailable")
		save(owner, []byte(items[0].Profile.Case))
	}
	result := map[string]credential{}
	for _, item := range items {
		require(item.Profile != nil && item.Profile.Case == items[0].Profile.Case && item.SyntheticPrivateKey == "", "invalid TLS registry input")
		c := makeCredential(item, dir)
		result[item.SourceLeaf] = c
	}
	output(result)
}
func installCredential(item endpoint, cache string) endpoint {
	proof := validateProfile(item)
	validateSynthetic(item, item.credential, proof)
	keyfile := filepath.Join(cache, item.DNS+"_"+item.SourceLeaf+".key")
	if raw, err := os.ReadFile(keyfile); err == nil {
		require(string(raw) == item.SyntheticPrivateKey, "synthetic node certificate identity changed")
	} else {
		require(errors.Is(err, os.ErrNotExist), "synthetic node credential cache unavailable")
		save(keyfile, []byte(item.SyntheticPrivateKey))
	}
	item.SyntheticPrivateKey = ""
	// Public DER is already sealed in prepared estate.json and verified here;
	// keep only the pins/provenance of that verification in node proof.
	item.Profile.PublicDER = nil
	item.Profile.IssuerDER = nil
	return item
}

func state(stage int) phase {
	raw := load(filepath.Join(stagePath(stage), "phase.json"))
	var item phase
	decode(bytes.NewReader(raw), &item)
	return item
}

func files(item phase) (string, []asset) {
	entries := append([]asset{}, item.Files...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	var lines strings.Builder
	for index, file := range entries {
		require(validAsset(file.Path) && (index == 0 || file.Path != entries[index-1].Path), "invalid installed path")
		raw := load(filepath.Join(stagePath(item.Stage), "files", filepath.FromSlash(file.Path)))
		require(digest(raw) == file.Hash, "installed file fingerprint differs")
		fmt.Fprintf(&lines, "%s\t%s\n", file.Path, file.Hash)
	}
	return digest([]byte(lines.String())), entries
}

// A sealed source socket relation is node + source port. Different DNS
// names on one socket are valid; a duplicate DNS on one socket is ambiguous.
func endpointSocketGroups(node string, endpoints []endpoint) map[int][]endpoint {
	groups := map[int][]endpoint{}
	sourceToRuntime := map[int]int{}
	runtimeToSource := map[int]int{}
	seen := map[struct {
		port int
		dns  string
	}]bool{}
	for _, item := range endpoints {
		src := item.SourceEndpoint
		require(validEndpoint(item) && hexDigest.MatchString(item.SourceLeaf) && src != nil &&
			src.Node == node && src.DNS == item.DNS && src.Port >= 1 && src.Port <= 65535, "invalid source-bound socket endpoint")
		key := struct {
			port int
			dns  string
		}{item.Port, item.DNS}
		require(!seen[key], "duplicate runtime SNI on one socket")
		seen[key] = true
		require(sourceToRuntime[src.Port] == 0 || sourceToRuntime[src.Port] == item.Port, "source socket split across runtime ports")
		require(runtimeToSource[item.Port] == 0 || runtimeToSource[item.Port] == src.Port, "distinct source sockets collapsed onto runtime port")
		sourceToRuntime[src.Port], runtimeToSource[item.Port] = item.Port, src.Port
		groups[item.Port] = append(groups[item.Port], item)
	}
	return groups
}

func seed(stage int) {
	var item phase
	decode(os.Stdin, &item)
	require(stage == item.Stage && nativeID.MatchString(item.Node) && len(item.Files) <= 160 &&
		len(item.Endpoints) <= 32, "unexpected estate role")
	endpointSocketGroups(item.Node, item.Endpoints)
	directory := stagePath(stage)
	check(os.MkdirAll(root, 0700))
	check(os.Mkdir(directory, 0700))
	certCache := filepath.Join(root, "certificates")
	check(os.MkdirAll(certCache, 0700))
	for index, file := range item.Files {
		require(validAsset(file.Path) && digest(file.Bytes) == file.Hash && len(file.Bytes) <= 128*1024,
			"unsafe or incorrect asset")
		target := filepath.Join(directory, "files", filepath.FromSlash(file.Path))
		check(os.MkdirAll(filepath.Dir(target), 0700))
		save(target, file.Bytes)
		item.Files[index].Bytes = nil
	}
	for index, service := range item.Endpoints {
		item.Endpoints[index] = installCredential(service, certCache)
	}
	save(filepath.Join(directory, "phase.json"), encoded(item))
	manifest, installed := files(item)
	output(map[string]any{"node": item.Node, "stage": stage, "manifestSHA256": manifest,
		"files": installed, "endpoints": item.Endpoints})
}

func serve(stage int) {
	item := state(stage)
	manifest, _ := files(item)
	require(len(item.Endpoints) > 0, "node has no service in this round")
	listeners := make([]net.Listener, 0, len(item.Endpoints))
	servers := make([]*http.Server, 0, len(item.Endpoints))
	defer func() {
		for _, server := range servers {
			server.Close()
		}
		for _, socket := range listeners {
			socket.Close()
		}
	}()
	groups := endpointSocketGroups(item.Node, item.Endpoints)
	ports := make([]int, 0, len(groups))
	for port := range groups {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	for _, port := range ports {
		pairs := map[string]tls.Certificate{}
		for _, endpoint := range groups[port] {
			certificate, err := tls.X509KeyPair([]byte(endpoint.Public),
				load(filepath.Join(root, "certificates", endpoint.DNS+"_"+endpoint.SourceLeaf+".key")))
			check(err)
			pairs[endpoint.DNS] = certificate
		}
		server := estateSocketServer(groups[port], pairs, item.Node, stage, manifest)
		listener, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		check(err)
		listeners = append(listeners, listener)
		servers = append(servers, server)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(sig)
	save(filepath.Join(stagePath(stage), "pid"), []byte(strconv.Itoa(os.Getpid())))
	check(serveEstateTLS(servers, listeners, sig))
}

// Each listener owns one immutable route table for its round. A single
// endpoint retains native regular-listener compatibility (including TLS
// clients without SNI). A shared socket needs an exact SNI to select both
// the source-bound TLS configuration and application status identity.
func estateSocketServer(group []endpoint, pairs map[string]tls.Certificate, node string, stage int, manifest string) *http.Server {
	require(len(group) > 0 && len(group) == len(pairs), "invalid estate socket route table")
	first := group[0]
	routes := map[string]endpoint{}
	cfgs := map[string]*tls.Config{}
	for _, item := range group {
		require(item.Port == first.Port && routes[item.DNS].DNS == "" && len(pairs[item.DNS].Certificate) > 0, "invalid estate socket route")
		routes[item.DNS] = item
		cfg := tlsProfile(item.Profile)
		cfg.Certificates = []tls.Certificate{pairs[item.DNS]}
		cfg.NextProtos = []string{"http/1.1"}
		cfgs[item.DNS] = cfg
	}
	handler := http.NewServeMux()
	handler.HandleFunc("GET /status", func(out http.ResponseWriter, req *http.Request) {
		target := first
		if len(group) > 1 {
			if req.TLS == nil {
				out.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
			var ok bool
			target, ok = routes[req.TLS.ServerName]
			if !ok || (req.Host != target.DNS && req.Host != net.JoinHostPort(target.DNS, strconv.Itoa(target.Port))) {
				out.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
		}
		out.Header().Set("Content-Type", "application/json")
		_, _ = out.Write(encoded(report{node, stage, target.Alias, manifest}))
	})
	server := estateHTTPServer(first.Profile, pairs[first.DNS], handler)
	if len(group) > 1 {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				cfg, ok := cfgs[hello.ServerName]
				if !ok {
					return nil, tls.AlertError(112)
				}
				return cfg, nil
			}}
	}
	return server
}

// Status service deliberately speaks HTTP/1.x: implicit HTTP/2 cipher
// requirements must not override the source-bound TLS policy.
func estateHTTPServer(profile *sourceProfile, certificate tls.Certificate, handler http.Handler) *http.Server {
	cfg := tlsProfile(profile)
	cfg.Certificates = []tls.Certificate{certificate}
	cfg.NextProtos = []string{"http/1.1"}
	return &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, TLSConfig: cfg}
}

// A failed listener invalidates the entire phase. The caller closes every
// server and listener on exit, including prebound sockets never accepted.
func serveEstateTLS(servers []*http.Server, listeners []net.Listener, stop <-chan os.Signal) error {
	failures := make(chan error, len(servers))
	for index, server := range servers {
		go func(server *http.Server, listener net.Listener) {
			err := server.ServeTLS(listener, "", "")
			if err == nil {
				err = errors.New("unexpected TLS server exit")
			}
			failures <- fmt.Errorf("estate TLS listener %s: %w", listener.Addr(), err)
		}(server, listeners[index])
	}
	select {
	case <-stop:
		return nil
	case err := <-failures:
		return err
	}
}

func waitSignal() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	<-sig
}

func closePhase(stage int) {
	path := filepath.Join(stagePath(stage), "pid")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		require(len(state(stage).Endpoints) == 0, "expected service process did not start")
		output(map[string]bool{"closed": false})
		return
	}
	check(err)
	pid, err := strconv.Atoi(string(raw))
	check(err)
	require(pid > 1, "unexpected service PID")
	line := load(fmt.Sprintf("/proc/%d/cmdline", pid))
	require(bytes.Equal(line, []byte("/estate\x00serve\x00"+strconv.Itoa(stage)+"\x00")), "refusing unrelated process")
	process, err := os.FindProcess(pid)
	check(err)
	check(process.Signal(syscall.SIGTERM))
	for i := 0; i < 25; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/cmdline", pid)); errors.Is(err, os.ErrNotExist) {
			check(os.Remove(path))
			output(map[string]bool{"closed": true})
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	require(false, "service process remained active")
}

func probe(control bool, local bool) {
	var want request
	decode(os.Stdin, &want)
	require(validEndpoint(want.Endpoint) && nativeID.MatchString(want.Node) && (want.Stage == 1 || want.Stage == 2),
		"unexpected estate probe scope")
	host := want.Peer
	require(localAlias.MatchString(host), "unexpected estate destination")
	if local {
		host = "127.0.0.1"
	}
	destination := net.JoinHostPort(host, strconv.Itoa(want.Endpoint.Port))
	dialer := net.Dialer{Timeout: 2 * time.Second}
	if control {
		connection, err := dialer.Dial("tcp", destination)
		if connection != nil {
			connection.Close()
		}
		require(errors.Is(err, syscall.ECONNREFUSED), "listener absence did not produce connection refusal")
		output(map[string]any{"absent": true, "node": want.Node, "port": want.Endpoint.Port})
		return
	}
	pool := x509.NewCertPool()
	require(pool.AppendCertsFromPEM([]byte(want.Endpoint.Authority)), "invalid estate certificate authority")
	require(want.Endpoint.Profile != nil && want.Endpoint.SyntheticPrivateKey == "" &&
		want.Endpoint.SourceEndpoint != nil && want.Endpoint.SourceEndpoint.Node == want.Node &&
		want.Endpoint.SourceEndpoint.DNS == want.Endpoint.DNS && want.Endpoint.SourceEndpoint.Port >= 1 &&
		want.Endpoint.SourceEndpoint.Port <= 65535, "missing source-bound probe profile or identity")
	cfg := tlsProfile(want.Endpoint.Profile)
	cfg.ServerName = want.Endpoint.DNS
	cfg.RootCAs = pool
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) != 1 {
			return errors.New("estate endpoint leaf count")
		}
		leaf := state.PeerCertificates[0]
		if digest(leaf.Raw) != want.Endpoint.Leaf || digest(leaf.RawSubjectPublicKeyInfo) != want.Endpoint.SPKI ||
			leaf.SignatureAlgorithm.String() != want.Endpoint.Signature || !keyShape(leaf.PublicKey, want.Endpoint.Profile.KeyAlgorithm, want.Endpoint.Profile.KeyBits) ||
			!equalNames(leaf.DNSNames, want.Endpoint.Profile.DNSNames) {
			return errors.New("estate endpoint cryptographic identity mismatch")
		}
		if len(state.VerifiedChains) != 1 || len(state.VerifiedChains[0]) == 0 {
			return errors.New("estate endpoint verified authority missing")
		}
		chain := state.VerifiedChains[0]
		if digest(chain[len(chain)-1].Raw) != want.Endpoint.Issuer {
			return errors.New("estate endpoint issuer mismatch")
		}
		return nil
	}
	wire, err := tls.DialWithDialer(&dialer, "tcp", destination, cfg)
	check(err)
	defer wire.Close()
	check(wire.SetDeadline(time.Now().Add(4 * time.Second)))
	_, err = fmt.Fprintf(wire, "GET /status HTTP/1.0\r\nHost: %s\r\n\r\n", want.Endpoint.DNS)
	check(err)
	response, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
	check(err)
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8192))
	check(err)
	server := report{want.Node, want.Stage, want.Endpoint.Alias, want.Manifest}
	require(response.StatusCode == http.StatusOK && bytes.Equal(body, encoded(server)), "unexpected native node status")
	tlsState := wire.ConnectionState()
	require(tlsState.ServerName == want.Endpoint.DNS, "runtime TLS SNI differs from requested endpoint")
	p := want.Endpoint.Profile
	if p.ObservedTLS != nil {
		require(tlsState.Version == version(*p.ObservedTLS), "runtime TLS negotiation differs from source observation")
	}
	if p.ObservedCipher != nil && tlsState.Version == tls.VersionTLS12 {
		if suite := sourceCipherSuite(*p.ObservedCipher); suite != 0 {
			require(tlsState.CipherSuite == suite, "runtime TLS1.2 cipher differs from source observation")
		}
	}
	leaf := tlsState.PeerCertificates[0]
	alg, bits, curve := shape(leaf.PublicKey)
	// CurveID is exposed by recent Go versions. An older toolchain remains
	// able to compile this harness, explicitly reporting an unknown group.
	var group *string
	field := reflect.ValueOf(tlsState).FieldByName("CurveID")
	if field.IsValid() && field.CanUint() && field.Uint() != 0 {
		name := fmt.Sprint(tls.CurveID(field.Uint()))
		group = ptr(name)
		if p.GroupApplied && p.ConfiguredGroup != nil {
			require(field.Uint() == uint64(stringGroup(p)[0]), "runtime TLS configured group mismatch")
		}
	}
	var curveName *string
	if curve != "" {
		curveName = ptr(curve)
	}
	verifiedChain := tlsState.VerifiedChains[0]
	runtime := map[string]any{"leafSHA256": digest(leaf.Raw), "spkiSHA256": digest(leaf.RawSubjectPublicKeyInfo),
		"issuerSHA256": digest(verifiedChain[len(verifiedChain)-1].Raw), "keyAlgorithm": alg, "keyBits": bits, "curve": curveName, "dnsNames": leaf.DNSNames,
		"signatureAlgorithm": leaf.SignatureAlgorithm.String(), "negotiatedTLS": tls.VersionName(tlsState.Version),
		"negotiatedCipher": tls.CipherSuiteName(tlsState.CipherSuite), "negotiatedGroup": group}
	output(map[string]any{"node": want.Node, "stage": want.Stage, "alias": want.Endpoint.Alias,
		"peer": want.Peer, "port": want.Endpoint.Port, "sni": tlsState.ServerName, "leafSHA256": want.Endpoint.Leaf,
		"sourceLeaf": want.Endpoint.SourceLeaf, "tls": tls.VersionName(tlsState.Version), "manifestSHA256": want.Manifest,
		"sourceObservedSPKISHA256": want.Endpoint.SourceSPKIActual, "sourceObservedSignatureAlgorithm": want.Endpoint.SourceSignature,
		"sourcePublicDERVerified": want.Endpoint.PublicDERVerified, "sourceIssuerDERVerified": want.Endpoint.IssuerDERVerified,
		"runtimeCrypto": runtime, "sourceEndpoint": want.Endpoint.SourceEndpoint})
}

// Read public bytes again after installation. Compare issuer signatures without a wall-clock dependency.
func publicState(stage int) map[string]string {
	dir := filepath.Join(stagePath(stage), "files")
	vals := map[string]string{}
	var leaf, anchor *x509.Certificate
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		file := filepath.ToSlash(rel)
		if file == "archive/identity.der" {
			data := load(path)
			key, err := x509.ParsePKIXPublicKey(data)
			check(err)
			der, err := x509.MarshalPKIXPublicKey(key)
			check(err)
			block, tail := pem.Decode(load(filepath.Join(dir, "archive", "identity.pub")))
			require(block != nil && block.Type == "PUBLIC KEY" && len(bytes.TrimSpace(tail)) == 0 &&
				bytes.Equal(data, der) && bytes.Equal(data, block.Bytes), "archive public key binding")
			return nil
		}
		if !strings.HasPrefix(file, "trust-evidence/") {
			return nil
		}
		base := entry.Name()
		raw := load(path)
		if strings.HasSuffix(file, ".pem") {
			block, tail := pem.Decode(raw)
			require(block != nil && block.Type == "CERTIFICATE" && len(bytes.TrimSpace(tail)) == 0, "certificate block")
			cert, err := x509.ParseCertificate(block.Bytes)
			check(err)
			if base == "trusted-roots.pem" {
				anchor = cert
				vals["anchor"] = digest(cert.Raw)
			} else {
				vals["leaf"] = digest(cert.Raw)
			}
		} else if strings.HasSuffix(file, ".der") {
			cert, err := x509.ParseCertificate(raw)
			check(err)
			if base == "presented.der" {
				leaf = cert
				vals["presented"] = digest(cert.Raw)
			} else {
				vals["registry"] = digest(cert.Raw)
			}
		} else if strings.HasSuffix(file, ".pub") || base == "known_hosts" {
			label := map[string]string{"host-identity.pub": "publisher", "peer-identity.pub": "neighbor",
				"known_hosts": "known", "pinned-peer.pub": "pin"}[base]
			fields := strings.Fields(string(raw))
			require(label != "" && len(fields) >= 2 && (fields[len(fields)-2] == "ssh-ed25519" || fields[len(fields)-2] == "ecdsa-sha2-nistp256"), "SSH public label")
			key, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
			check(err)
			if fields[len(fields)-2] == "ssh-ed25519" {
				require(len(key) == 51, "SSH public key length")
			} else {
				require(len(key) == 104, "SSH P-256 key length")
				x, y := elliptic.Unmarshal(elliptic.P256(), key[len(key)-65:])
				require(x != nil && y != nil, "invalid SSH P-256 point")
			}
			vals[label] = digest(key)
		}
		return nil
	})
	if !os.IsNotExist(err) {
		check(err)
	}
	if anchor != nil || leaf != nil {
		require(anchor != nil && leaf != nil, "incomplete trust store")
		vals["chain"] = "mismatch"
		if bytes.Equal(leaf.RawIssuer, anchor.RawSubject) && leaf.CheckSignatureFrom(anchor) == nil {
			vals["chain"] = "verified"
		}
	}
	return vals
}

func main() {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}()
	require(len(os.Args) >= 2 && len(os.Args) <= 3, "action and optional phase required")
	switch os.Args[1] {
	case "idle":
		waitSignal()
		return
	case "credentials":
		credentials()
		return
	case "probe":
		probe(false, false)
		return
	case "absent":
		probe(true, false)
		return
	case "absent-local":
		probe(true, true)
		return
	}
	require(len(os.Args) == 3, "phase required")
	stage, err := strconv.Atoi(os.Args[2])
	check(err)
	require(stage == 1 || stage == 2, "invalid phase")
	switch os.Args[1] {
	case "seed":
		seed(stage)
	case "serve":
		serve(stage)
	case "close":
		closePhase(stage)
	case "file-check":
		item := state(stage)
		manifest, assets := files(item)
		output(map[string]any{"node": item.Node, "stage": stage, "manifestSHA256": manifest, "files": assets, "identity": publicState(stage)})
	default:
		require(false, "unknown node action")
	}
}
