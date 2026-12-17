package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"strings"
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
	var record struct {
		Payload          []json.RawMessage
		ContentRef       string
		RegisterSequence uint64
	}
	decode(raw, &record)
	require(len(record.Payload) == 4 && record.RegisterSequence > 0, "invalid register record")
	var area, number, action string
	var revision uint64
	decode(record.Payload[0], &area)
	decode(record.Payload[1], &number)
	decode(record.Payload[2], &revision)
	decode(record.Payload[3], &action)
	_, err := hex.DecodeString(record.ContentRef)
	require(err == nil && len(record.ContentRef) == 64 && revision > 0 && area != "" && number != "", "invalid register fields")
	opcode := map[string]byte{"accept": 1, "withdraw": 2}[action]
	require(opcode != 0, "invalid register action")
	// Journal frames include sequence and action even if the content identifier stays unchanged.
	frame := []byte{opcode}
	frame = binary.AppendUvarint(frame, record.RegisterSequence)
	frame = binary.AppendUvarint(frame, revision)
	for _, part := range []string{strings.ToUpper(area), strings.ToUpper(number)} {
		frame = append(binary.AppendUvarint(frame, uint64(len(part))), part...)
	}
	return map[string]any{"sequence": record.RegisterSequence, "frame_key": base64.RawURLEncoding.EncodeToString(frame), "register_adler32": fmt.Sprintf("%08x", adler32.Checksum(frame))}
}
