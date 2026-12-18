package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func export(input io.Reader) ([]byte, error) {
	journal := csv.NewReader(input)
	journal.FieldsPerRecord = 5
	records, err := journal.ReadAll()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	table := csv.NewWriter(&out)
	header := []string{"merchant", "channel", "capture", "gross_cents", "status", "digest"}
	if err := table.Write(header); err != nil {
		return nil, err
	}
	for i, fields := range records {
		cents, err := strconv.ParseInt(fields[3], 10, 64)
		if fields[0] == "" || fields[2] == "" || err != nil || cents < 1 || fields[4] != "captured" {
			return nil, fmt.Errorf("invalid capture at row %d", i+1)
		}
		for _, field := range fields {
			if strings.Contains(field, "|") {
				return nil, errors.New("reserved digest separator in a field")
			}
		}
		sum := sha256.Sum256([]byte(strings.Join(fields, "|")))
		if err := table.Write(append(fields, fmt.Sprintf("%x", sum))); err != nil {
			return nil, err
		}
	}
	table.Flush()
	return out.Bytes(), table.Error()
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("provide one capture journal")
	}
	file, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := export(file)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
