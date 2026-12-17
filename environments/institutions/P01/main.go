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
	"sort"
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

type revocation struct {
	Number  string
	Version uint16
	Time    string
}

func process(raw json.RawMessage) map[string]any {
	fields(raw, "district", "batch", "revocations", "snapshotDigest")
	var record struct {
		District, SnapshotDigest string
		Batch                    uint32
		Revocations              *[]revocation
	}
	decode(raw, &record)
	_, err := hex.DecodeString(record.SnapshotDigest)
	require(err == nil && len(record.SnapshotDigest) == 64 && record.District != "" && len(record.District) <= 255 && record.Batch > 0, "invalid published batch")
	frame := binary.BigEndian.AppendUint32(nil, record.Batch)
	frame = append(append(frame, byte(len(record.District))), record.District...)
	rows := []revocation{}
	presence := "missing"
	if record.Revocations != nil {
		presence = "provided"
		rows = *record.Revocations
	}
	frame = append(frame, byte(len(presence)))
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Number != b.Number {
			return a.Number < b.Number
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Time < b.Time
	})
	for _, row := range rows {
		clock, err := time.Parse("15:04", row.Time)
		require(err == nil && row.Version > 0 && len(row.Number) > 0 && len(row.Number) <= 255, "invalid revocation entry")
		frame = append(append(frame, byte(len(row.Number))), row.Number...)
		frame = binary.BigEndian.AppendUint16(frame, row.Version)
		frame = binary.BigEndian.AppendUint16(frame, uint16(clock.Hour()*60+clock.Minute()))
	}
	return map[string]any{"list_presence": presence, "row_count": len(rows), "snapshot_crc32c": fmt.Sprintf("%08x", crc32.Checksum(frame, crc32.MakeTable(crc32.Castagnoli)))}
}
