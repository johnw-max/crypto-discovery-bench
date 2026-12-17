package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc64"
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

type voucher struct {
	Store, Serial, Sale string
	Cents               *uint32
}

func process(raw json.RawMessage) map[string]any {
	var delivery struct {
		Upload string
		Rows   []voucher
	}
	decode(raw, &delivery)
	upload, err := hex.DecodeString(delivery.Upload)
	require(err == nil && len(upload) == 32 && len(delivery.Rows) > 0, "invalid voucher delivery")
	type identity struct{ store, serial string }
	index := make(map[identity]voucher)
	var total uint64
	for _, row := range delivery.Rows {
		require(len(row.Store) > 0 && len(row.Store) <= 255 && len(row.Serial) > 0 && len(row.Serial) <= 255 && len(row.Sale) > 0 && len(row.Sale) <= 255 && row.Cents != nil, "invalid voucher row")
		key := identity{row.Store, row.Serial}
		if existing, found := index[key]; found {
			require(existing.Sale == row.Sale && *existing.Cents == *row.Cents, "inconsistent voucher replay")
			continue
		}
		index[key] = row
		total += uint64(*row.Cents)
	}
	keys := make([]identity, 0, len(index))
	for key := range index {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].store == keys[j].store {
			return keys[i].serial < keys[j].serial
		}
		return keys[i].store < keys[j].store
	})
	frame := []byte{}
	for _, key := range keys {
		row := index[key]
		for _, field := range []string{row.Store, row.Serial, row.Sale} {
			frame = append(append(frame, byte(len(field))), field...)
		}
		frame = binary.AppendUvarint(frame, uint64(*row.Cents))
	}
	return map[string]any{"unique_vouchers": len(index), "voucher_total": total, "store_index_crc64": fmt.Sprintf("%016x", crc64.Checksum(frame, crc64.MakeTable(crc64.ISO)))}
}
