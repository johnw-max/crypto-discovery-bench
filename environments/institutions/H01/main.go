package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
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
	fields(raw, "campus", "date", "session", "ticket", "revision", "reader", "trustsIssuer", "reference")
	var record struct {
		Campus, Date, Session, Ticket, Reader, Reference string
		Revision                                         uint16
		TrustsIssuer                                     *bool
	}
	decode(raw, &record)
	date, err := time.Parse("2006-01-02", record.Date)
	require(err == nil && record.Campus != "" && record.Session != "" && record.Ticket != "" && record.Revision > 0 && record.TrustsIssuer != nil, "invalid ticket")
	_, err = hex.DecodeString(record.Reference)
	require(err == nil && len(record.Reference) == 64, "invalid ticket reference")
	// Generate a compact diagnostic frame for the two distinct reader paths.
	readerID := map[string]byte{"fixed": 1, "mobile": 2}[record.Reader]
	require(readerID != 0, "unknown reader")
	frame := []byte{readerID, 0}
	if *record.TrustsIssuer {
		frame[1] = 1
	}
	frame = binary.BigEndian.AppendUint16(frame, record.Revision)
	frame = binary.BigEndian.AppendUint32(frame, uint32(date.Unix()/86400))
	for _, token := range []string{record.Campus, record.Session, record.Ticket} {
		require(len(token) <= 255, "ticket field too long")
		frame = append(append(frame, byte(len(token))), token...)
	}
	return map[string]any{"reader_id": readerID, "frame_bytes": len(frame), "ticket_crc32": fmt.Sprintf("%08x", crc32.ChecksumIEEE(frame))}
}
