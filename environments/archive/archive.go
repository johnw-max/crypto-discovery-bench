// Independently check a signed archive record without writing plaintext or keys.
// The caller supplies the expected audience, stage and issuer fingerprint separately.
package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

type packet struct {
	Algorithm string
	KDF       string
	Context   []byte
	Salt      []byte
	IV        []byte
	Sealed    []byte
	PublicKey []byte
	Signature []byte
}
type request struct {
	Packet   packet
	Master   []byte
	ProofKey []byte
	Issuer   string
	Expected string
	Stage    int
}
type identity struct {
	Service  string
	Channel  string
	Stage    int
	Field    string
	Shape    string
	Value    json.RawMessage
	Document string
}

func hash(data []byte) string {
	d := sha256.Sum256(data)
	return hex.EncodeToString(d[:])
}
func verify(p packet) error {
	message := bytes.Join([][]byte{p.Context, p.Salt, p.IV, p.Sealed}, nil)
	parsed, err := x509.ParsePKIXPublicKey(p.PublicKey)
	if err != nil {
		return errors.New("key format")
	}
	sum := sha256.Sum256(message)
	switch key := parsed.(type) {
	case ed25519.PublicKey:
		if p.Algorithm == "ed" && ed25519.Verify(key, message, p.Signature) {
			return nil
		}
	case *ecdsa.PublicKey:
		if p.Algorithm == "ec" && key.Curve.Params().BitSize == 256 && ecdsa.VerifyASN1(key, sum[:], p.Signature) {
			return nil
		}
	case *rsa.PublicKey:
		if p.Algorithm == "rsa" && key.N.BitLen() == 2048 {
			options := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
			if rsa.VerifyPSS(key, crypto.SHA256, sum[:], p.Signature, options) == nil {
				return nil
			}
		}
	}
	return errors.New("signature")
}
func open(p packet, master []byte) ([]byte, error) {
	if len(master) != 32 || len(p.Salt) != 16 || len(p.IV) != 12 {
		return nil, errors.New("format")
	}
	var key []byte
	var err error
	switch p.KDF {
	case "hkdf":
		key, err = hkdf.Key(sha256.New, master, p.Salt, string(p.Context), 32)
	case "pbkdf2":
		key, err = pbkdf2.Key(sha256.New, string(master), p.Salt, 120000, 32)
	default:
		return nil, errors.New("recipe")
	}
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	data, err := gcm.Open(nil, p.IV, p.Sealed, p.Context)
	if err != nil {
		return nil, errors.New("seal")
	}
	return data, nil
}
func process(in request) (map[string]any, error) {
	p := in.Packet
	if hash(p.PublicKey) != in.Issuer {
		return nil, errors.New("issuer")
	}
	if err := verify(p); err != nil {
		return nil, err
	}
	data, err := open(p, in.Master)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var x identity
	if err := json.Unmarshal(data, &x); err != nil || len(x.Value) == 0 {
		return nil, errors.New("record")
	}
	if x.Stage != in.Stage {
		return nil, errors.New("stage")
	}
	if x.Service != in.Expected {
		return nil, errors.New("audience")
	}
	header, err := json.Marshal([]any{x.Service, x.Stage, x.Channel, x.Field, p.Algorithm, p.KDF, in.Issuer})
	if err != nil || !bytes.Equal(p.Context, header) {
		return nil, errors.New("context")
	}
	if len(in.ProofKey) != 32 {
		return nil, errors.New("confirmation key")
	}
	mac := hmac.New(sha512.New384, in.ProofKey)
	mac.Write(data)
	return map[string]any{
		"digest": hash(data), "document": x.Document, "proof": hex.EncodeToString(mac.Sum(nil)),
		"issuer": in.Issuer, "scope": x.Field, "channel": x.Channel,
		"service": x.Service, "stage": x.Stage, "shape": x.Shape,
	}, nil
}
func main() {
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	dec.DisallowUnknownFields()
	var rows []request
	if dec.Decode(&rows) != nil || len(rows) == 0 || len(rows) > 20 || dec.Decode(new(any)) != io.EOF {
		fmt.Fprintln(os.Stderr, "invalid work order")
		os.Exit(2)
	}
	answers := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		answer, err := process(row)
		if err != nil {
			answer = map[string]any{"error": err.Error()}
		}
		answers = append(answers, answer)
		clear(row.Master)
		clear(row.ProofKey)
	}
	if json.NewEncoder(os.Stdout).Encode(answers) != nil {
		os.Exit(3)
	}
}
