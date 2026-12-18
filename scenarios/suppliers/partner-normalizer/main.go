package main

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

type transfer struct {
	Merchant string `json:"merchant"`
	Channel  string `json:"channel"`
	Capture  string `json:"capture"`
	Cents    int64  `json:"cents"`
	Digest   string `json:"source_digest"`
}

func decode(row []string) (transfer, error) {
	var t transfer
	digest := sha256.Sum256([]byte(strings.Join(row[:5], "|")))
	if row[5] != hex.EncodeToString(digest[:]) {
		return t, errors.New("source checksum mismatch")
	}
	for _, field := range row[:5] {
		if strings.Contains(field, "|") {
			return t, errors.New("ambiguous source field")
		}
	}
	cents, err := strconv.ParseInt(row[3], 10, 64)
	if err != nil || cents < 1 || row[4] != "captured" || row[0] == "" || row[2] == "" {
		return t, errors.New("invalid capture")
	}
	if row[1] != "wallet" && row[1] != "card" {
		return t, errors.New("unknown channel")
	}
	return transfer{row[0], row[1], row[2], cents, row[5]}, nil
}

func normalize(input io.Reader) error {
	table := csv.NewReader(input)
	table.FieldsPerRecord = 6
	header, err := table.Read()
	if err != nil {
		return err
	}
	if !slices.Equal(header, []string{"merchant", "channel", "capture", "gross_cents", "status", "digest"}) {
		return errors.New("unrecognized export header")
	}
	batch := make([]transfer, 0)
	for {
		row, err := table.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		record, err := decode(row)
		if err != nil {
			return err
		}
		batch = append(batch, record)
	}
	return json.NewEncoder(os.Stdout).Encode(batch)
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("provide one export file")
	}
	file, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer file.Close()
	return normalize(file)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
