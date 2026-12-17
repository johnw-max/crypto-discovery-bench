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

type measurement struct {
	Sequence    uint16
	Temperature *int16
	Signature   string
}

func process(raw json.RawMessage) map[string]any {
	var report struct {
		Site, Box, Seal string
		Measurements    []measurement
		Checksum        string `json:"ingest_checksum"`
	}
	decode(raw, &report)
	_, err := hex.DecodeString(report.Checksum)
	require(err == nil && len(report.Checksum) == 64 && len(report.Measurements) > 0, "invalid sensor report")
	var buffer []byte
	for _, part := range []string{report.Site, report.Box, report.Seal} {
		require(len(part) > 0 && len(part) <= 255, "invalid sensor lot")
		buffer = append(append(buffer, byte(len(part))), part...)
	}
	order := report.Measurements
	for _, row := range order {
		require(row.Sequence > 0 && row.Temperature != nil && row.Signature != "", "invalid sensor reading")
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.Sequence != b.Sequence {
			return a.Sequence < b.Sequence
		}
		if *a.Temperature != *b.Temperature {
			return *a.Temperature < *b.Temperature
		}
		return a.Signature < b.Signature
	})
	var previous measurement
	gaps, duplicates, distinct := 0, 0, 0
	for i, row := range order {
		if i > 0 && row.Sequence == previous.Sequence && *row.Temperature == *previous.Temperature && row.Signature == previous.Signature {
			duplicates++
			continue
		}
		if i == 0 || row.Sequence != previous.Sequence {
			if i > 0 {
				gaps += int(row.Sequence-previous.Sequence) - 1
			}
			distinct++
		}
		// Encode the difference between sequence numbers; gap counts describe the stream, not product rules.
		buffer = binary.AppendUvarint(buffer, uint64(row.Sequence-previous.Sequence))
		buffer = binary.AppendVarint(buffer, int64(*row.Temperature))
		require(len(row.Signature) <= 255, "sensor status too long")
		buffer = append(append(buffer, byte(len(row.Signature))), row.Signature...)
		previous = row
	}
	return map[string]any{"distinct_sequences": distinct, "repeated_measurements": duplicates, "interior_gaps": gaps, "delta_crc32": fmt.Sprintf("%08x", crc32.ChecksumIEEE(buffer))}
}
