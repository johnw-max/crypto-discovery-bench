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

type receipt struct {
	Fields                                   []json.RawMessage
	TextRef, Clock, Domain, Receipt, Content string
	ValidMark                                *bool
}

func process(raw json.RawMessage) map[string]any {
	var set struct{ Rows []receipt }
	decode(raw, &set)
	require(len(set.Rows) > 0, "missing receipt rows")
	type stamp struct {
		key     string
		ordinal uint32
		seconds uint32
		marked  bool
	}
	stamps := make(map[string]stamp)
	seconds := make(map[string]bool)
	for _, row := range set.Rows {
		require(len(row.Fields) == 5 && row.Domain != "" && row.Receipt != "" && row.Content != "" && row.ValidMark != nil, "invalid receipt row")
		var window, tender, timestamp string
		var edition, ordinal uint32
		decode(row.Fields[0], &window)
		decode(row.Fields[1], &tender)
		decode(row.Fields[2], &edition)
		decode(row.Fields[3], &ordinal)
		decode(row.Fields[4], &timestamp)
		when, err := time.Parse("2006-01-02 15:04:05 MST", timestamp)
		require(err == nil && when.Location() == time.UTC && when.Format("15:04:05") == row.Clock && window != "" && tender != "" && edition > 0 && ordinal > 0, "invalid receipt timestamp")
		_, err = hex.DecodeString(row.TextRef)
		require(err == nil && len(row.TextRef) == 64, "invalid receipt reference")
		key := fmt.Sprintf("%q/%q/%d/%q/%q/%q/%q", window, tender, edition, row.Domain, row.Receipt, row.Content, row.TextRef)
		value := stamp{key, ordinal, uint32(when.Hour()*3600 + when.Minute()*60 + when.Second()), *row.ValidMark}
		if prior, found := stamps[key]; found {
			require(prior == value, "conflicting duplicate receipt")
		}
		stamps[key] = value
		seconds[timestamp] = true
	}
	order := make([]stamp, 0, len(stamps))
	for _, item := range stamps {
		order = append(order, item)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].seconds != order[j].seconds {
			return order[i].seconds < order[j].seconds
		}
		return order[i].key < order[j].key
	})
	var frame []byte
	for _, item := range order {
		frame = binary.BigEndian.AppendUint32(frame, item.seconds)
		frame = binary.BigEndian.AppendUint32(frame, item.ordinal)
		if item.marked {
			frame = append(frame, 1)
		} else {
			frame = append(frame, 0)
		}
		frame = append(frame, item.key...)
		frame = append(frame, 0)
	}
	return map[string]any{"unique_receipts": len(order), "replays": len(set.Rows) - len(order), "distinct_timestamps": len(seconds), "timeline_crc32": fmt.Sprintf("%08x", crc32.ChecksumIEEE(frame))}
}
