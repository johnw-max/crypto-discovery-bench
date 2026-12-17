package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"sort"
	"time"
)

type entry struct {
	At             string
	Device         string
	Profile        string
	BindingAtEntry *string
}
type accessJournal struct{ EntryJournal []entry }
type line struct {
	Device         string  `json:"device"`
	Minutes        []int   `json:"entryMinutes"`
	BindingChanges int     `json:"bindingChanges"`
	Mismatches     int     `json:"mismatches"`
	Unbound        int     `json:"unbound"`
	LastBinding    *string `json:"lastObservedBinding"`
}

func process(data accessJournal) (any, error) {
	if data.EntryJournal == nil {
		return nil, errors.New("missing entry journal")
	}
	devices := make(map[string][]entry)
	for _, row := range data.EntryJournal {
		if _, err := time.Parse("15:04", row.At); err != nil || row.Device == "" || row.Profile == "" || (row.BindingAtEntry != nil && *row.BindingAtEntry == "") {
			return nil, errors.New("invalid access entry")
		}
		devices[row.Device] = append(devices[row.Device], row)
	}
	keys := make([]string, 0, len(devices))
	for device := range devices {
		keys = append(keys, device)
	}
	sort.Strings(keys)
	lines := make([]line, 0, len(keys))
	index := fnv.New32a()
	for _, device := range keys {
		rows := devices[device]
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].At < rows[j].At })
		result := line{Device: device}
		frame(index, device)
		index.Write(binary.AppendUvarint(nil, uint64(len(rows))))
		for i, row := range rows {
			clock, _ := time.Parse("15:04", row.At)
			minute := clock.Hour()*60 + clock.Minute()
			if i > 0 && minute == result.Minutes[i-1] && binding(row.BindingAtEntry) != binding(result.LastBinding) {
				return nil, errors.New("indeterminate binding order at same minute")
			}
			if i > 0 && binding(row.BindingAtEntry) != binding(result.LastBinding) {
				result.BindingChanges++
			}
			result.Minutes = append(result.Minutes, minute)
			if row.BindingAtEntry == nil {
				result.Unbound++
			} else if *row.BindingAtEntry != row.Profile {
				result.Mismatches++
			}
			result.LastBinding = row.BindingAtEntry
			index.Write(binary.AppendUvarint(nil, uint64(minute)))
			frame(index, row.Profile)
			frame(index, binding(row.BindingAtEntry))
		}
		lines = append(lines, result)
	}
	return map[string]any{"deviceTimelines": lines, "profileTimelineFNV32": fmt.Sprintf("%08x", index.Sum32())}, nil
}

func binding(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
func frame(out io.Writer, value string) {
	out.Write(binary.AppendUvarint(nil, uint64(len(value))))
	io.WriteString(out, value)
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string         `json:"name"`
		Stage    int            `json:"stage"`
		Document *accessJournal `json:"document"`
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
