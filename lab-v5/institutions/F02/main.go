package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"sort"
	"time"
)

type receipt struct {
	ID         string  `json:"id"`
	Channel    string  `json:"channel"`
	Queue      string  `json:"queue"`
	Received   string  `json:"received"`
	VerifiedAt *string `json:"verified_at"`
}
type receiptFeed struct {
	Receipts []receipt `json:"receipts"`
}
type queueSummary struct {
	Queue      string   `json:"queue"`
	Elapsed    []uint32 `json:"verifiedSeconds"`
	Unverified int      `json:"unverified"`
	Checksum   string   `json:"durationAdler32"`
}

func clock(value string) (int, error) {
	parsed, err := time.Parse("15:04:05", value)
	return parsed.Hour()*3600 + parsed.Minute()*60 + parsed.Second(), err
}

func process(data receiptFeed) (any, error) {
	if data.Receipts == nil {
		return nil, errors.New("missing receipt feed")
	}
	groups := make(map[string]*queueSummary)
	seen := make(map[[3]string]bool)
	for _, row := range data.Receipts {
		key := [3]string{row.Channel, row.Queue, row.ID}
		start, err := clock(row.Received)
		if err != nil || row.Queue == "" || row.Channel == "" || row.ID == "" || seen[key] {
			return nil, errors.New("invalid or duplicate receipt")
		}
		seen[key] = true
		group := groups[row.Queue]
		if group == nil {
			group = &queueSummary{Queue: row.Queue, Elapsed: []uint32{}}
			groups[row.Queue] = group
		}
		if row.VerifiedAt == nil {
			group.Unverified++
			continue
		}
		end, err := clock(*row.VerifiedAt)
		if err != nil || end < start {
			return nil, errors.New("invalid same-day verification clock")
		}
		group.Elapsed = append(group.Elapsed, uint32(end-start))
	}
	output := make([]queueSummary, 0, len(groups))
	for _, group := range groups {
		sort.Slice(group.Elapsed, func(i, j int) bool { return group.Elapsed[i] < group.Elapsed[j] })
		packed := binary.BigEndian.AppendUint32(nil, uint32(group.Unverified))
		for _, duration := range group.Elapsed {
			packed = binary.BigEndian.AppendUint32(packed, duration)
		}
		group.Checksum = hex.EncodeToString(binary.BigEndian.AppendUint32(nil, adler32.Checksum(packed)))
		output = append(output, *group)
	}
	sort.Slice(output, func(i, j int) bool { return output[i].Queue < output[j].Queue })
	return output, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string       `json:"name"`
		Stage    int          `json:"stage"`
		Document *receiptFeed `json:"document"`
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
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"queues": result})
}

func main() {
	if err := run(os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
