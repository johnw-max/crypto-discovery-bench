package main

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

type offer struct {
	Lane     string
	Transfer string
	Session  string
	Epoch    uint32
	Target   string
}
type handoff struct {
	Offer          *offer
	SourceRetained *bool `json:"source_retained"`
}

func process(data handoff) (any, error) {
	if data.Offer == nil || data.SourceRetained == nil {
		return nil, errors.New("missing handoff fields")
	}
	task := data.Offer
	if task.Epoch == 0 {
		return nil, errors.New("zero epoch")
	}
	token := []byte{1}
	for tag, field := range []string{task.Lane, task.Transfer, task.Session, task.Target} {
		if field == "" || len(field) > 255 {
			return nil, errors.New("invalid control token field")
		}
		token = append(token, byte(tag+1), byte(len(field)))
		token = append(token, field...)
	}
	token = append(token, 5, 4)
	token = binary.BigEndian.AppendUint32(token, task.Epoch)
	retained := byte(0)
	if *data.SourceRetained {
		retained = 1
	}
	token = append(token, 6, 1, retained)
	digest := sha512.Sum512_256(token)
	return map[string]any{"controlToken": base64.RawURLEncoding.EncodeToString(token), "epoch": task.Epoch, "retainedFlag": retained, "tokenSHA512_256": fmt.Sprintf("%x", digest)}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string   `json:"name"`
		Stage    int      `json:"stage"`
		Document *handoff `json:"document"`
	}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&exchange); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected bytes after exchange")
	}
	if exchange.Name == "" || exchange.Stage < 1 || exchange.Stage > 2 || exchange.Document == nil {
		return errors.New("invalid exchange envelope")
	}
	result, err := process(*exchange.Document)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if err := run(os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
