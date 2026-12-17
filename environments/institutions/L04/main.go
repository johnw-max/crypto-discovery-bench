package main

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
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

type segment struct {
	zone, serial, bill, unit string
	count                    uint32
}

func process(raw json.RawMessage) map[string]any {
	var report struct {
		Folio  [][]json.RawMessage
		Digest string `json:"folio_digest"`
	}
	decode(raw, &report)
	_, err := hex.DecodeString(report.Digest)
	require(err == nil && len(report.Digest) == 64 && len(report.Folio) > 0, "invalid piece folio")
	segments := make([]segment, 0, len(report.Folio))
	versions := make(map[string]bool)
	var total uint64
	for _, tuple := range report.Folio {
		require(len(tuple) == 5, "invalid piece tuple")
		var row segment
		decode(tuple[0], &row.zone)
		decode(tuple[1], &row.serial)
		decode(tuple[2], &row.bill)
		decode(tuple[3], &row.unit)
		decode(tuple[4], &row.count)
		parts := strings.Split(row.bill, "/")
		require(len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" && row.count > 0, "invalid versioned bill")
		segments = append(segments, row)
		versions[row.bill] = true
		total += uint64(row.count)
	}
	sort.Slice(segments, func(i, j int) bool {
		a, b := segments[i], segments[j]
		if a.bill != b.bill {
			return a.bill < b.bill
		}
		if a.zone != b.zone {
			return a.zone < b.zone
		}
		if a.unit != b.unit {
			return a.unit < b.unit
		}
		if a.serial != b.serial {
			return a.serial < b.serial
		}
		return a.count < b.count
	})
	var frame []byte
	for _, row := range segments {
		for _, field := range []string{row.bill, row.zone, row.unit, row.serial} {
			require(len(field) > 0 && len(field) <= 255, "invalid piece index field")
			frame = append(append(frame, byte(len(field))), field...)
		}
		frame = binary.AppendUvarint(frame, uint64(row.count))
	}
	seal := binary.BigEndian.AppendUint32(nil, crc32.Checksum(frame, crc32.MakeTable(crc32.Koopman)))
	return map[string]any{"bill_versions": len(versions), "piece_total": total, "label_checksum": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seal)}
}
