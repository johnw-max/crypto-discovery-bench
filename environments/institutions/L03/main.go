package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

type ride struct {
	Ticket            []json.RawMessage
	Station, ID, Book string
	Key               string `json:"ride_key"`
}

func process(raw json.RawMessage) map[string]any {
	var batch struct {
		Watermarks map[string]string
		Entries    []ride
	}
	decode(raw, &batch)
	require(len(batch.Watermarks) > 0 && batch.Entries != nil, "missing transit watermarks")
	earliest, latest := 1440, 0
	stationLines := make([]string, 0, len(batch.Watermarks))
	for station, clock := range batch.Watermarks {
		when, err := time.Parse("15:04", clock)
		require(err == nil && station != "", "invalid station watermark")
		minute := when.Hour()*60 + when.Minute()
		earliest = min(earliest, minute)
		latest = max(latest, minute)
		stationLines = append(stationLines, fmt.Sprintf("%q %04d\n", station, minute))
	}
	entryLines := make(map[string]bool)
	for _, entry := range batch.Entries {
		_, hasWatermark := batch.Watermarks[entry.Station]
		_, err := hex.DecodeString(entry.Key)
		require(err == nil && len(entry.Key) == 64 && len(entry.Ticket) == 5 && hasWatermark && entry.ID != "" && entry.Book != "", "invalid transit entry")
		var parts [4]string
		for i := range parts {
			decode(entry.Ticket[i], &parts[i])
			require(parts[i] != "", "empty ticket field")
		}
		var edition uint32
		decode(entry.Ticket[4], &edition)
		require(edition > 0, "invalid ticket edition")
		entryLines[fmt.Sprintf("%q %q %q %q %d %q %q %q\n", parts[0], parts[1], parts[2], parts[3], edition, entry.Station, entry.ID, entry.Book)] = true
	}
	entries := make([]string, 0, len(entryLines))
	for line := range entryLines {
		entries = append(entries, line)
	}
	sort.Strings(stationLines)
	sort.Strings(entries)
	digest := sha512.New()
	for _, line := range stationLines {
		_, _ = io.WriteString(digest, line)
	}
	_, _ = io.WriteString(digest, "\n")
	for _, line := range entries {
		_, _ = io.WriteString(digest, line)
	}
	return map[string]any{"station_spread_minutes": latest - earliest, "distinct_ride_rows": len(entries), "duplicate_ride_rows": len(batch.Entries) - len(entries), "coverage_sha512": fmt.Sprintf("%x", digest.Sum(nil))}
}
