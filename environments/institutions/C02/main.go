package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

type pointer struct {
	Tenant  string
	Object  string
	Label   string
	Version string
}
type pointerChange struct {
	Previous pointer
	Staged   pointer
	At       string
}

func process(data pointerChange) (any, error) {
	current, next := data.Previous, data.Staged
	if current.Tenant == "" || current.Object == "" || current.Tenant != next.Tenant || current.Object != next.Object || current.Label == "" || next.Label == "" {
		return nil, errors.New("version pair does not share an object scope")
	}
	at, err := time.Parse("15:04", data.At)
	if err != nil {
		return nil, err
	}
	minute := at.Hour()*60 + at.Minute()
	before, e1 := strconv.ParseInt(current.Version, 10, 63)
	after, e2 := strconv.ParseInt(next.Version, 10, 63)
	if e1 != nil || e2 != nil || before < 0 || after < 0 {
		return nil, errors.New("invalid version ordinal")
	}
	route := binary.AppendUvarint(nil, uint64(minute))
	for _, field := range []string{current.Tenant, current.Object, current.Label, next.Label} {
		route = binary.AppendUvarint(route, uint64(len(field)))
		route = append(route, field...)
	}
	route = binary.AppendUvarint(route, uint64(before))
	route = binary.AppendUvarint(route, uint64(after))
	digest := sha256.Sum224(route)
	return map[string]any{"versionDelta": after - before, "changedLabel": current.Label != next.Label, "changeMinute": minute, "versionFrame": hex.EncodeToString(route), "frameSHA224": fmt.Sprintf("%x", digest)}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string         `json:"name"`
		Stage    int            `json:"stage"`
		Document *pointerChange `json:"document"`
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
