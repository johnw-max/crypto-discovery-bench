package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

type runRow struct {
	Entry   []string
	Address string
}
type runManifest struct{ Runs []runRow }
type workWindow struct {
	Scope         string `json:"scope"`
	Process       string `json:"process"`
	Runs          int    `json:"runs"`
	Signers       int    `json:"signers"`
	SpanMinutes   int    `json:"spanMinutes"`
	ReferenceRoot string `json:"referenceRoot"`
}

func process(data runManifest) (any, error) {
	if data.Runs == nil {
		return nil, errors.New("missing run manifest")
	}
	windows := make(map[[2]string][]runRow)
	for _, row := range data.Runs {
		if len(row.Entry) != 7 {
			return nil, errors.New("run entry requires seven fields")
		}
		for _, value := range row.Entry {
			if value == "" {
				return nil, errors.New("run field is empty")
			}
		}
		var normalized bytes.Buffer
		encoder := json.NewEncoder(&normalized)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(row.Entry); err != nil {
			return nil, err
		}
		digest := sha512.Sum384(bytes.TrimSuffix(normalized.Bytes(), []byte("\n")))
		want, err := hex.DecodeString(row.Address)
		if err != nil || !bytes.Equal(want, digest[:]) {
			return nil, errors.New("run content address does not match body")
		}
		if _, err := time.Parse("15:04", row.Entry[6]); err != nil {
			return nil, err
		}
		key := [2]string{row.Entry[3], row.Entry[5]}
		windows[key] = append(windows[key], row)
	}
	keys := make([][2]string, 0, len(windows))
	for key := range windows {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	output := make([]workWindow, 0, len(windows))
	for _, key := range keys {
		slice := windows[key]
		signers := make(map[string]bool)
		start, end := 24*60, 0
		addresses := make(map[string]bool)
		for _, row := range slice {
			at, _ := time.Parse("15:04", row.Entry[6])
			minute := at.Hour()*60 + at.Minute()
			start = min(start, minute)
			end = max(end, minute)
			signers[row.Entry[4]] = true
			addresses[row.Address] = true
		}
		refs := make([]string, 0, len(addresses))
		for address := range addresses {
			refs = append(refs, address)
		}
		sort.Strings(refs)
		output = append(output, workWindow{key[0], key[1], len(refs), len(signers), end - start, treeRoot(refs)})
	}
	return map[string]any{"workWindows": output}, nil
}

func treeRoot(references []string) string {
	nodes := make([][32]byte, 0, len(references))
	for _, reference := range references {
		raw, _ := hex.DecodeString(reference)
		nodes = append(nodes, sha256.Sum256(append([]byte{0}, raw...)))
	}
	for len(nodes) > 1 {
		next := make([][32]byte, 0, (len(nodes)+1)/2)
		for i := 0; i < len(nodes); i += 2 {
			pair := append([]byte{1}, nodes[i][:]...)
			pair = append(pair, nodes[min(i+1, len(nodes)-1)][:]...)
			next = append(next, sha256.Sum256(pair))
		}
		nodes = next
	}
	return fmt.Sprintf("%x", nodes[0])
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string       `json:"name"`
		Stage    int          `json:"stage"`
		Document *runManifest `json:"document"`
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
