package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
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
		Handoff []json.RawMessage
		PassRef string
	}
	decode(raw, &record)
	require(len(record.Handoff) == 5, "invalid transfer tuple")
	var item, pass, branch, deadline string
	var serial uint16
	decode(record.Handoff[0], &item)
	decode(record.Handoff[1], &pass)
	decode(record.Handoff[2], &serial)
	decode(record.Handoff[3], &branch)
	decode(record.Handoff[4], &deadline)
	expiry, err := time.Parse(time.RFC3339, deadline)
	require(err == nil && expiry.Unix() >= 0 && serial > 0, "invalid transfer deadline")
	_, err = hex.DecodeString(record.PassRef)
	require(err == nil && len(record.PassRef) == 64, "invalid pass reference")
	// Render a bounded, length-prefixed transfer index with the day partition in UTC.
	frame := binary.BigEndian.AppendUint64(nil, uint64(expiry.Unix())/86400)
	frame = binary.BigEndian.AppendUint32(frame, uint32(expiry.Unix()%86400))
	frame = binary.BigEndian.AppendUint16(frame, serial)
	for _, component := range []string{branch, item, pass} {
		require(len(component) > 0 && len(component) <= 255, "invalid transfer index field")
		frame = append(append(frame, byte(len(component))), component...)
	}
	return map[string]any{"expiry_utc_day": expiry.UTC().Format("2006-01-02"), "second_within_day": expiry.Unix() % 86400, "transfer_sha512_256": fmt.Sprintf("%x", sha512.Sum512_256(frame))}
}
