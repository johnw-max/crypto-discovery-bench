package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"strconv"
)

type transfer struct {
	Product string
	Chain   uint16
	Witness uint16
	Label   string
}
type archive struct{ ArchiveTransfers []transfer }

func process(data archive) (any, error) {
	if data.ArchiveTransfers == nil {
		return nil, errors.New("missing archive list")
	}
	type anchor struct{ product, chain, witness uint16 }
	unique := make(map[anchor]bool)
	witnesses := make(map[uint16]bool)
	for _, entry := range data.ArchiveTransfers {
		index, err := strconv.ParseUint(entry.Product, 10, 16)
		if err != nil || index == 0 || entry.Chain == 0 || entry.Witness == 0 {
			return nil, errors.New("invalid archive locator")
		}
		unique[anchor{uint16(index), entry.Chain, entry.Witness}] = true
		witnesses[entry.Witness] = true
	}
	ordered := make([]anchor, 0, len(unique))
	for entry := range unique {
		ordered = append(ordered, entry)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.product != b.product {
			return a.product < b.product
		}
		if a.chain != b.chain {
			return a.chain < b.chain
		}
		return a.witness < b.witness
	})
	var directory []byte
	for _, entry := range ordered {
		directory = binary.BigEndian.AppendUint16(directory, entry.product)
		directory = binary.BigEndian.AppendUint16(directory, entry.chain)
		directory = binary.BigEndian.AppendUint16(directory, entry.witness)
	}
	digest := crc32.Checksum(directory, crc32.MakeTable(crc32.Castagnoli))
	return map[string]any{"locatorDirectory": hex.EncodeToString(directory), "distinctWitnesses": len(witnesses), "directoryCRC32C": fmt.Sprintf("%08x", digest)}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string   `json:"name"`
		Stage    int      `json:"stage"`
		Document *archive `json:"document"`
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
