package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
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

type ledgerTotal struct {
	Debit, Credit int64
	Count         uint32
}

func process(raw json.RawMessage) map[string]any {
	var book struct {
		Batch, Fingerprint string
		Postings           []struct {
			Merchant string
			Amount   *int64
		}
	}
	decode(raw, &book)
	_, err := hex.DecodeString(book.Fingerprint)
	require(err == nil && len(book.Fingerprint) == 64 && book.Batch != "" && len(book.Batch) <= 65535 && len(book.Postings) > 0, "invalid batch posting")
	totals := make(map[string]ledgerTotal)
	var debit, credit int64
	for _, posting := range book.Postings {
		require(posting.Merchant != "" && len(posting.Merchant) <= 65535 && posting.Amount != nil && *posting.Amount >= -1_000_000_000 && *posting.Amount <= 1_000_000_000, "invalid posting")
		total := totals[posting.Merchant]
		if *posting.Amount < 0 {
			total.Debit -= *posting.Amount
			debit -= *posting.Amount
		} else {
			total.Credit += *posting.Amount
			credit += *posting.Amount
		}
		total.Count++
		totals[posting.Merchant] = total
	}
	merchants := make([]string, 0, len(totals))
	for merchant := range totals {
		merchants = append(merchants, merchant)
	}
	sort.Strings(merchants)
	frame := append(binary.LittleEndian.AppendUint16(nil, uint16(len(book.Batch))), book.Batch...)
	for _, merchant := range merchants {
		frame = append(binary.LittleEndian.AppendUint16(frame, uint16(len(merchant))), merchant...)
		row := totals[merchant]
		frame = binary.LittleEndian.AppendUint32(frame, row.Count)
		frame = binary.LittleEndian.AppendUint64(frame, uint64(row.Debit))
		frame = binary.LittleEndian.AppendUint64(frame, uint64(row.Credit))
	}
	fingerprint := fnv.New128a()
	_, _ = fingerprint.Write(frame)
	return map[string]any{"merchant_groups": len(merchants), "debit_cents": debit, "net_cents": credit - debit, "reconcile_fnv128a": fmt.Sprintf("%x", fingerprint.Sum(nil))}
}
