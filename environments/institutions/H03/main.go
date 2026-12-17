package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc64"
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
		District, Month, Applicant, Channel, Time, CaseKey string
		Edition                                            uint16
	}
	decode(raw, &record)
	month, err := time.Parse("2006-01", record.Month)
	require(err == nil && month.Year() >= 2000 && month.Year() < 2100, "invalid intake month")
	clock, err := time.Parse("15:04", record.Time)
	require(err == nil, "invalid intake clock")
	key, err := hex.DecodeString(record.CaseKey)
	require(err == nil && len(key) == 32 && record.District != "" && record.Applicant != "" && record.Edition > 0, "invalid case key")
	minute := clock.Hour()*60 + clock.Minute()
	route := map[string]byte{"relay": 1, "transport": 2}[record.Channel]
	require(route != 0, "unknown intake route")
	// Four-hour routing segments are for handoff reconciliation only.
	bucket := minute / 240
	frame := []byte{route, byte(bucket), byte(month.Year() - 2000), byte(month.Month())}
	frame = binary.LittleEndian.AppendUint16(frame, uint16(minute))
	frame = binary.LittleEndian.AppendUint16(frame, record.Edition)
	frame = append(frame, key...)
	return map[string]any{"arrival_minute": minute, "route_segment": int(route)*10 + bucket, "handoff_crc64": fmt.Sprintf("%016x", crc64.Checksum(frame, crc64.MakeTable(crc64.ECMA)))}
}
