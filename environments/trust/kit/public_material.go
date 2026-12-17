package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"time"
)

type request struct {
	Name          string
	LeafKind      string
	PublisherRole string
	RootRole      string
}

type publicCert struct {
	PEM       string `json:"pem"`
	DER       []byte `json:"der"`
	SPKI      string `json:"spki"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits"`
}

type ca struct {
	cert   *x509.Certificate
	key    crypto.Signer
	public publicCert
}

func require(ok bool, message string) {
	if !ok {
		fmt.Fprintln(os.Stderr, message)
		os.Exit(1)
	}
}

func signer(kind string) crypto.Signer {
	var result crypto.Signer
	var err error
	switch kind {
	case "p256":
		result, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		result, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ed25519":
		_, result, err = ed25519.GenerateKey(rand.Reader)
	case "rsa":
		result, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		require(false, "unsupported public material kind")
	}
	require(err == nil, "key generation failed")
	return result
}

func template(common, role string) x509.Certificate {
	number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 125))
	require(err == nil, "serial generation failed")
	number.Add(number, big.NewInt(1))
	clock := time.Now().UTC().Truncate(time.Minute)
	return x509.Certificate{
		SerialNumber: number, Subject: pkix.Name{CommonName: common, OrganizationalUnit: []string{role}},
		NotBefore: clock.Add(-24 * time.Hour), NotAfter: clock.Add(366 * 24 * time.Hour),
		BasicConstraintsValid: true,
	}
}

func render(der []byte) (*x509.Certificate, publicCert) {
	certificate, err := x509.ParseCertificate(der)
	require(err == nil, "invalid generated certificate")
	spki := fmt.Sprintf("%x", sha256.Sum256(certificate.RawSubjectPublicKeyInfo))
	var algorithm string
	var bits int
	switch key := certificate.PublicKey.(type) {
	case *ecdsa.PublicKey:
		algorithm, bits = "EC", key.Params().BitSize
	case ed25519.PublicKey:
		algorithm, bits = "Ed25519", 256
	case *rsa.PublicKey:
		algorithm, bits = "RSA", key.N.BitLen()
	default:
		require(false, "unexpected public key")
	}
	return certificate, publicCert{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der, spki, algorithm, bits}
}

func authority(common, role, keyKind string) ca {
	key := signer(keyKind)
	spec := template(common, role)
	spec.IsCA = true
	spec.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	encoded, err := x509.CreateCertificate(rand.Reader, &spec, &spec, key.Public(), key)
	require(err == nil, "could not issue synthetic authority")
	certificate, public := render(encoded)
	require(certificate.CheckSignatureFrom(certificate) == nil, "synthetic authority signature failed")
	return ca{certificate, key, public}
}

func identity(parent ca, key crypto.Signer, dns, role string) publicCert {
	spec := template(dns, role)
	spec.DNSNames = []string{dns}
	spec.KeyUsage = x509.KeyUsageDigitalSignature
	spec.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	encoded, err := x509.CreateCertificate(rand.Reader, &spec, parent.cert, key.Public(), parent.key)
	require(err == nil, "could not issue synthetic identity")
	certificate, public := render(encoded)
	require(certificate.CheckSignatureFrom(parent.cert) == nil && certificate.VerifyHostname(dns) == nil,
		"synthetic identity verification failed")
	return public
}

func sshPublic(kind string) string {
	var algorithm string
	var fields [][]byte
	if kind == "ed25519" || kind == "rsa" {
		algorithm = "ssh-ed25519"
		fields = [][]byte{signer("ed25519").Public().(ed25519.PublicKey)}
	} else {
		algorithm = "ecdsa-sha2-nistp256"
		key := signer("p256").Public().(*ecdsa.PublicKey)
		point, err := key.Bytes()
		require(err == nil, "cannot encode ECDSA public point")
		fields = [][]byte{[]byte("nistp256"), point}
	}
	var frame []byte
	for _, field := range append([][]byte{[]byte(algorithm)}, fields...) {
		frame = append(binary.BigEndian.AppendUint32(frame, uint32(len(field))), field...)
	}
	return algorithm + " " + base64.StdEncoding.EncodeToString(frame)
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	require(err == nil && len(raw) <= 65536, "invalid input size")
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.DisallowUnknownFields()
	var req request
	require(reader.Decode(&req) == nil && reader.Decode(new(any)) == io.EOF, "invalid input")
	require(regexp.MustCompile("^[a-z][0-9]{2}$").MatchString(req.Name) &&
		req.PublisherRole != "" && req.RootRole != "", "invalid synthetic subject")
	base := req.Name + ".trust.test"
	rootA := authority("authority-a."+base, req.RootRole, "p256")
	rootB := authority("authority-b."+base, req.RootRole, "p384")
	leafKeyA, leafKeyB := signer(req.LeafKind), signer(req.LeafKind)
	host := "publisher." + base
	certificates := map[string]publicCert{
		"rootA": rootA.public, "rootB": rootB.public,
		"leafA":    identity(rootA, leafKeyA, host, req.PublisherRole),
		"leafB":    identity(rootA, leafKeyB, host, req.PublisherRole),
		"leafA2":   identity(rootA, leafKeyA, host, req.PublisherRole),
		"leafB2":   identity(rootB, leafKeyB, host, req.PublisherRole),
		"neighbor": identity(rootB, leafKeyB, "neighbor."+base, req.RootRole),
	}
	ssh := map[string]string{"a": sshPublic(req.LeafKind), "b": sshPublic(req.LeafKind), "neighbor": sshPublic(req.LeafKind)}
	require(json.NewEncoder(os.Stdout).Encode(map[string]any{"certificates": certificates, "ssh": ssh}) == nil,
		"could not render public material")
}
