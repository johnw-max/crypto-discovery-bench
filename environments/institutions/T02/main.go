package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
)

type ledgerNotice struct {
	Batch    string
	Contract string
	Currency string
	Amount   *int64
	Transfer string
}
type ledgerFeed struct{ Notices []ledgerNotice }
type settlement struct {
	Currency    string   `json:"currency"`
	Amount      string   `json:"amountMinor"`
	Contracts   []string `json:"contracts"`
	AmountMod97 int64    `json:"amountSequenceMod97"`
}

func process(data ledgerFeed) (any, error) {
	if data.Notices == nil {
		return nil, errors.New("missing ledger notices")
	}
	groups := make(map[string][]ledgerNotice)
	seen := make(map[[3]string]bool)
	for _, item := range data.Notices {
		reference, err := hex.DecodeString(item.Transfer)
		key := [3]string{item.Currency, item.Contract, item.Batch}
		if err != nil || len(reference) != 48 || item.Amount == nil || *item.Amount < 0 || item.Batch == "" || item.Contract == "" || !currency(item.Currency) || seen[key] {
			return nil, errors.New("invalid or duplicate remittance notice")
		}
		seen[key] = true
		groups[item.Currency] = append(groups[item.Currency], item)
	}
	currencies := make([]string, 0, len(groups))
	for code := range groups {
		currencies = append(currencies, code)
	}
	sort.Strings(currencies)
	output := make([]settlement, 0, len(currencies))
	for _, code := range currencies {
		group := groups[code]
		sort.Slice(group, func(i, j int) bool {
			if group[i].Contract != group[j].Contract {
				return group[i].Contract < group[j].Contract
			}
			return group[i].Batch < group[j].Batch
		})
		total := new(big.Int)
		result := settlement{Currency: code}
		for _, item := range group {
			total.Add(total, big.NewInt(*item.Amount))
			if len(result.Contracts) == 0 || result.Contracts[len(result.Contracts)-1] != item.Contract {
				result.Contracts = append(result.Contracts, item.Contract)
			}
			digits := strconv.FormatInt(*item.Amount, 10)
			// Two length digits delimit variable-width amounts within the sequence.
			for _, digit := range fmt.Sprintf("%02d%s", len(digits), digits) {
				result.AmountMod97 = (10*result.AmountMod97 + int64(digit-'0')) % 97
			}
		}
		result.Amount = total.String()
		output = append(output, result)
	}
	return map[string]any{"settlementByCurrency": output}, nil
}

func currency(value string) bool {
	return len(value) == 3 && strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string      `json:"name"`
		Stage    int         `json:"stage"`
		Document *ledgerFeed `json:"document"`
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
