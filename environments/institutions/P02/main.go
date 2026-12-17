package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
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

type entry struct {
	clock, collection, object, action, pages, attested, copyFlag string
	edition, serial                                              int
}

func process(raw json.RawMessage) map[string]any {
	var record struct {
		Envelopes []struct {
			Ref string
			Raw []json.RawMessage
		}
	}
	decode(raw, &record)
	require(len(record.Envelopes) > 0, "missing decision envelopes")
	unique := make(map[entry]string)
	editions := make(map[string]bool)
	for _, envelope := range record.Envelopes {
		_, err := hex.DecodeString(envelope.Ref)
		require(err == nil && len(envelope.Ref) == 64 && len(envelope.Raw) == 9, "invalid decision envelope")
		var row entry
		var serial string
		decode(envelope.Raw[0], &row.clock)
		decode(envelope.Raw[1], &row.collection)
		decode(envelope.Raw[2], &row.object)
		decode(envelope.Raw[3], &row.edition)
		decode(envelope.Raw[4], &serial)
		decode(envelope.Raw[5], &row.action)
		decode(envelope.Raw[6], &row.pages)
		decode(envelope.Raw[7], &row.attested)
		decode(envelope.Raw[8], &row.copyFlag)
		row.serial, err = strconv.Atoi(serial)
		require(err == nil && strconv.Itoa(row.serial) == serial && row.serial > 0 && row.edition > 0 && row.collection != "" && row.object != "", "invalid decision ordinal")
		_, err = time.Parse("15:04", row.clock)
		require(err == nil, "invalid decision clock")
		require(row.action == "open" || row.action == "hold", "invalid decision action")
		require((row.attested == "true" || row.attested == "false") && (row.copyFlag == "true" || row.copyFlag == "false"), "invalid decision flags")
		pages := strings.Split(row.pages, ",")
		for _, page := range pages {
			require(page != "", "invalid page identifier")
		}
		sort.Strings(pages)
		row.pages = strings.Join(pages, ",")
		editions[fmt.Sprintf("%q/%q/%d", row.collection, row.object, row.edition)] = true
		// Collapse retransmissions of the same decision while retaining the first observed clock.
		clock := row.clock
		row.clock = ""
		if prior, found := unique[row]; !found || clock < prior {
			unique[row] = clock
		}
	}
	lines := make([]string, 0, len(unique))
	for row, clock := range unique {
		lines = append(lines, fmt.Sprintf("%q/%q/%d/%d/%q/%q/%s/%s/%s\n", row.collection, row.object, row.edition, row.serial, row.action, row.pages, row.attested, row.copyFlag, clock))
	}
	sort.Strings(lines)
	digest := fnv.New64a()
	for _, line := range lines {
		_, _ = io.WriteString(digest, line)
	}
	return map[string]any{"unique_decisions": len(unique), "retransmissions": len(record.Envelopes) - len(unique), "scoped_editions": len(editions), "history_fnv64a": fmt.Sprintf("%x", digest.Sum(nil))}
}
