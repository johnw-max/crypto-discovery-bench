package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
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

type bill struct {
	Carrier, Bill, Manifest, Index string
	Edition                        uint32
}

func process(raw json.RawMessage) map[string]any {
	var transit struct{ Bills []bill }
	decode(raw, &transit)
	require(len(transit.Bills) > 0, "missing transit bills")
	order := transit.Bills
	for _, row := range order {
		_, err := hex.DecodeString(row.Index)
		require(err == nil && len(row.Index) == 64 && row.Carrier != "" && row.Bill != "" && row.Edition > 0 && row.Manifest != "", "invalid issued bill")
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.Bill != b.Bill {
			return a.Bill < b.Bill
		}
		if a.Carrier != b.Carrier {
			return a.Carrier < b.Carrier
		}
		if a.Edition != b.Edition {
			return a.Edition < b.Edition
		}
		return a.Manifest < b.Manifest
	})
	// Build offset indexes for carrier-scoped bill histories, without checking local delivery receipts.
	var ledger bytes.Buffer
	writer := csv.NewWriter(&ledger)
	type family struct{ billID, carrier string }
	families := make(map[family]int)
	for slot, row := range order {
		key := family{row.Bill, row.Carrier}
		if _, found := families[key]; !found {
			families[key] = slot
		}
		require(writer.Write([]string{row.Bill, row.Carrier, strconv.Itoa(families[key]), strconv.FormatUint(uint64(row.Edition), 10), row.Manifest}) == nil, "cannot encode bill index")
	}
	writer.Flush()
	require(writer.Error() == nil, "cannot flush bill index")
	return map[string]any{"bill_rows": len(order), "carrier_scopes": len(families), "bill_index_sha256": fmt.Sprintf("%x", sha256.Sum256(ledger.Bytes()))}
}
