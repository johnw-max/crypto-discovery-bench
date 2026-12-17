package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc64"
	"io"
	"os"
	"sort"
)

type completion struct {
	Document   string
	Caller     string
	Profile    string
	Algorithm  string
	AuditIndex string
}
type auditFeed struct{ CompletionFeed []completion }
type methodWindow struct {
	Algorithm   string   `json:"algorithm"`
	Documents   []string `json:"documents"`
	CallerCount int      `json:"callerCount"`
	IndexCRC64  string   `json:"indexCRC64"`
}

func process(data auditFeed) (any, error) {
	if data.CompletionFeed == nil {
		return nil, errors.New("missing audit feed")
	}
	partitions := make(map[string][]completion)
	for _, item := range data.CompletionFeed {
		digest, err := hex.DecodeString(item.AuditIndex)
		if err != nil || len(digest) != 48 || item.Caller == "" || item.Document == "" || item.Profile == "" || item.Algorithm == "" {
			return nil, errors.New("invalid completion reference")
		}
		item.AuditIndex = hex.EncodeToString(digest)
		partitions[item.Algorithm] = append(partitions[item.Algorithm], item)
	}
	windows := make([]methodWindow, 0, len(partitions))
	table := crc64.MakeTable(crc64.ECMA)
	for method, completions := range partitions {
		callerSet := make(map[string]bool)
		documentSet := make(map[string]bool)
		indexSet := make(map[string]bool)
		for _, item := range completions {
			callerSet[item.Caller] = true
			documentSet[item.Document] = true
			indexSet[item.AuditIndex] = true
		}
		references := sorted(indexSet)
		checksum := crc64.New(table)
		for _, ref := range references {
			digest, _ := hex.DecodeString(ref)
			checksum.Write(digest)
		}
		windows = append(windows, methodWindow{method, sorted(documentSet), len(callerSet), fmt.Sprintf("%016x", checksum.Sum64())})
	}
	sort.Slice(windows, func(i, j int) bool { return windows[i].Algorithm < windows[j].Algorithm })
	return map[string]any{"methodWindows": windows}, nil
}

func sorted(entries map[string]bool) []string {
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string     `json:"name"`
		Stage    int        `json:"stage"`
		Document *auditFeed `json:"document"`
	}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&exchange); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected bytes after exchange")
	}
	if exchange.Name == "" || exchange.Stage < 1 || exchange.Stage > 2 || exchange.Document == nil {
		return errors.New("invalid exchange envelope")
	}
	result, err := process(*exchange.Document)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if err := run(os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
