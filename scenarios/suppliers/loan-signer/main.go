package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type revision struct {
	Application string
	Action      string
	Revision    int
	Prior       string
}

func prepare(args []string) (revision, error) {
	next := revision{Application: "SAMPLE-LENDING-17"}
	switch {
	case len(args) == 1 && args[0] == "1":
		next.Revision, next.Action = 1, "approve"
	case len(args) == 2 && args[0] == "2":
		prior, err := hex.DecodeString(args[1])
		if err != nil || len(prior) != sha256.Size {
			return next, errors.New("expected the previous document's SHA-256")
		}
		next.Revision, next.Action, next.Prior = 2, "amend", hex.EncodeToString(prior)
	default:
		return next, errors.New("expected 1 or 2 followed by a prior digest")
	}
	return next, nil
}

func deposit(folder, name string, data []byte) error {
	f, err := os.OpenFile(filepath.Join(folder, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func issue(args []string) error {
	if len(args) < 2 {
		return errors.New("provide an empty output directory and a revision")
	}
	record, err := prepare(args[1:])
	if err != nil {
		return err
	}
	files, err := os.ReadDir(args[0])
	if err != nil {
		return err
	}
	if len(files) != 0 {
		return errors.New("output directory must be empty")
	}
	message, err := json.Marshal(record)
	if err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return err
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := deposit(args[0], "signer.pem", key); err != nil {
		return err
	}
	if err := deposit(args[0], "application.json", message); err != nil {
		return err
	}
	return deposit(args[0], "application.sig", ed25519.Sign(private, message))
}

func main() {
	if err := issue(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
