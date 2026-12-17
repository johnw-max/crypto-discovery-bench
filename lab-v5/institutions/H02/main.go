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
		Manifest    []json.RawMessage
		ManifestRef string
	}
	decode(raw, &record)
	require(len(record.Manifest) == 4, "expected manifest tuple")
	var volume, copyID string
	var revision int
	var members []string
	decode(record.Manifest[0], &volume)
	decode(record.Manifest[1], &copyID)
	decode(record.Manifest[2], &revision)
	decode(record.Manifest[3], &members)
	_, err := hex.DecodeString(record.ManifestRef)
	require(err == nil && len(record.ManifestRef) == 64 && volume != "" && copyID != "" && revision > 0 && len(members) > 0, "invalid manifest")
	sort.Strings(members)
	index := make([]string, 0, len(members))
	duplicateSlots := 0
	for _, member := range members {
		root, part, found := strings.Cut(member, "-")
		require(found && root != "" && part != "", "invalid member slot")
		if len(index) > 0 && index[len(index)-1] == member {
			duplicateSlots++
			continue
		}
		index = append(index, member)
	}
	var catalog bytes.Buffer
	fmt.Fprintf(&catalog, "%q/%q/%d\n", volume, copyID, revision)
	for slot, item := range index {
		fmt.Fprintf(&catalog, "%d:%q\n", slot+1, item)
	}
	return map[string]any{"distinct_members": len(index), "duplicate_slots": duplicateSlots, "catalog_sha384": fmt.Sprintf("%x", sha512.Sum384(catalog.Bytes()))}
}
