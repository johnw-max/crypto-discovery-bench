package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"regexp"
)

type exchange struct {
	Name     string          `json:"name"`
	Stage    int             `json:"stage"`
	Document json.RawMessage `json:"document"`
}

func decode(raw []byte, value any) {
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.DisallowUnknownFields()
	require(reader.Decode(value) == nil, "invalid exchange fields")
	require(reader.Decode(new(any)) == io.EOF, "trailing exchange data")
}

func require(ok bool, message string) {
	if !ok {
		fmt.Fprintln(os.Stderr, message)
		os.Exit(1)
	}
}

func fields(raw json.RawMessage, names ...string) {
	var object map[string]json.RawMessage
	decode(raw, &object)
	for _, name := range names {
		_, present := object[name]
		require(present, "missing exchange field: "+name)
	}
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20+1))
	require(err == nil && len(raw) <= 1<<20, "invalid exchange size")
	fields(raw, "name", "stage", "document")
	var message exchange
	decode(raw, &message)
	require(message.Name != "" && (message.Stage == 1 || message.Stage == 2), "invalid exchange envelope")
	result := process(message.Document)
	require(json.NewEncoder(os.Stdout).Encode(result) == nil, "output failed")
}

func process(raw json.RawMessage) map[string]any {
	var request struct {
		Move         json.RawMessage
		RequestToken string `json:"request_token"`
	}
	decode(raw, &request)
	fields(request.Move, "order", "origin_reservation", "release")
	var move struct {
		Order   string
		Origin  string `json:"origin_reservation"`
		Release *string
	}
	decode(request.Move, &move)
	_, err := hex.DecodeString(request.RequestToken)
	require(err == nil && len(request.RequestToken) == 64 && move.Order != "" && move.Origin != "", "invalid inventory move")
	identifier := regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	require(identifier.MatchString(move.Order) && identifier.MatchString(move.Origin), "invalid reservation identifier")
	count := 2
	query := "order=" + move.Order + "&origin=" + move.Origin
	if move.Release != nil {
		require(identifier.MatchString(*move.Release), "invalid release identifier")
		query += "&release=" + *move.Release
		count++
	}
	frame := []byte(query)
	return map[string]any{"field_count": count, "receipt_supplied": move.Release != nil, "route_adler32": fmt.Sprintf("%08x", adler32.Checksum(frame)), "route_key": base64.RawURLEncoding.EncodeToString(frame)}
}
