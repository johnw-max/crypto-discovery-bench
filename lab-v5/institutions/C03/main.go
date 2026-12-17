package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

type assertion struct {
	IssuedAt  string
	Audience  string
	Assertion string
	Identity  string
}
type publication struct {
	Published  []string
	Assertions []assertion
}

func process(data publication) (any, error) {
	if data.Published == nil || data.Assertions == nil {
		return nil, errors.New("missing publication or assertions")
	}
	ids := make(map[string]bool)
	for _, label := range data.Published {
		if label == "" {
			return nil, errors.New("empty publication identity")
		}
		ids[label] = true
	}
	ordered := make([]string, 0, len(ids))
	for label := range ids {
		ordered = append(ordered, label)
	}
	sort.Strings(ordered)
	positions := make(map[string]int)
	for i, label := range ordered {
		positions[label] = i
	}

	activity := make([]byte, (len(ordered)+7)/8)
	audiences := make(map[string]bool)
	unlisted := make(map[string]bool)
	firstHours := make(map[string]int)
	for _, row := range data.Assertions {
		at, err := time.Parse("15:04", row.IssuedAt)
		if err != nil || row.Identity == "" || row.Audience == "" || row.Assertion == "" {
			return nil, errors.New("invalid assertion event")
		}
		audiences[row.Audience] = true
		if old, ok := firstHours[row.Identity]; !ok || at.Hour() < old {
			firstHours[row.Identity] = at.Hour()
		}
		if position, ok := positions[row.Identity]; ok {
			activity[position/8] |= 1 << (position % 8)
		} else {
			unlisted[row.Identity] = true
		}
	}
	layout := struct {
		IDs  []string `json:"ids"`
		Bits string   `json:"bits"`
	}{ordered, base64.RawURLEncoding.EncodeToString(activity)}
	layoutBytes, err := json.Marshal(layout)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(layoutBytes)
	return map[string]any{"publishedOrder": ordered, "activityBits": layout.Bits, "firstHours": firstHours, "distinctAudiences": len(audiences), "unlistedIdentities": len(unlisted), "layoutChecksum": fmt.Sprintf("%x", digest)}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string       `json:"name"`
		Stage    int          `json:"stage"`
		Document *publication `json:"document"`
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
