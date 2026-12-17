package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"os"
	"sort"
	"time"
)

type clearingRow struct {
	Order       int64
	Units       int64
	Amount      int64
	Account     string
	Environment string
	Currency    string
	Day         string
	Time        string
	State       string
	Ref         *int64
}
type clearingFeed struct{ Receipts []clearingRow }
type segment struct {
	Environment string `json:"environment"`
	Currency    string `json:"currency"`
	State       string `json:"state"`
	Rows        int    `json:"unique"`
	Units       int64  `json:"units"`
	Amount      int64  `json:"amount"`
}

func process(data clearingFeed) (any, error) {
	if data.Receipts == nil {
		return nil, errors.New("missing clearing receipts")
	}
	groups := make(map[[3]string]*segment)
	observed := make(map[string]bool)
	var keys []string
	for _, row := range data.Receipts {
		if _, err := time.Parse("01-02", row.Day); err != nil {
			return nil, err
		}
		if _, err := time.Parse("15:04:05", row.Time); err != nil {
			return nil, err
		}
		if row.Order <= 0 || row.Units < 0 || row.Amount < 0 || row.Account == "" || row.Environment == "" || row.Currency == "" || row.State == "" {
			return nil, errors.New("invalid clearing receipt dimensions")
		}
		logicalKey, err := json.Marshal([]any{row.Environment, row.Currency, row.State, row.Day, row.Account, row.Order, row.Ref, row.Units, row.Amount})
		if err != nil {
			return nil, err
		}
		if observed[string(logicalKey)] {
			continue
		}
		observed[string(logicalKey)] = true
		keys = append(keys, string(logicalKey))
		bucket := [3]string{row.Environment, row.Currency, row.State}
		group := groups[bucket]
		if group == nil {
			group = &segment{Environment: row.Environment, Currency: row.Currency, State: row.State}
			groups[bucket] = group
		}
		if row.Units > math.MaxInt64-group.Units || row.Amount > math.MaxInt64-group.Amount {
			return nil, errors.New("clearing sum overflows")
		}
		group.Rows++
		group.Units += row.Units
		group.Amount += row.Amount
	}
	out := make([]segment, 0, len(groups))
	for _, group := range groups {
		out = append(out, *group)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Environment != b.Environment {
			return a.Environment < b.Environment
		}
		if a.Currency != b.Currency {
			return a.Currency < b.Currency
		}
		return a.State < b.State
	})
	sort.Strings(keys)
	manifest := fnv.New64a()
	for _, key := range keys {
		fmt.Fprintln(manifest, key)
	}
	return map[string]any{"segments": out, "repeatedRows": len(data.Receipts) - len(keys), "logicalManifestFNV64": fmt.Sprintf("%016x", manifest.Sum64())}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string        `json:"name"`
		Stage    int           `json:"stage"`
		Document *clearingFeed `json:"document"`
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
