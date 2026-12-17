package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

type pulse struct {
	At     string
	Domain string
	Reader string
	Ref    string
	Units  *uint32
}
type batch struct {
	Slot  string
	Items []pulse
}
type rollup struct {
	Domain                string   `json:"domain"`
	Events                int      `json:"events"`
	RepeatEvents          int      `json:"repeatEvents"`
	DistinctObservations  int      `json:"distinctObservations"`
	ObservedUnits         uint64   `json:"observedUnits"`
	ConflictingReferences []string `json:"conflictingReferences"`
	FurthestLeadMinutes   int      `json:"furthestLeadMinutes"`
}

func process(data batch) (any, error) {
	slot, err := time.Parse("15:04", data.Slot)
	if err != nil || data.Items == nil {
		return nil, errors.New("invalid interval header")
	}
	window := slot.Hour()*60 + slot.Minute()
	groups := make(map[string][]pulse)
	for _, row := range data.Items {
		if _, err := time.Parse("15:04", row.At); err != nil || !wireSafe(row.Domain) || !wireSafe(row.Reader) || !wireSafe(row.Ref) || row.Units == nil {
			return nil, errors.New("invalid interval item")
		}
		groups[row.Domain] = append(groups[row.Domain], row)
	}
	keys := make([]string, 0, len(groups))
	for domain := range groups {
		keys = append(keys, domain)
	}
	sort.Strings(keys)
	output := make([]rollup, 0, len(groups))
	var manifest strings.Builder
	for _, domain := range keys {
		items := groups[domain]
		report := rollup{Domain: domain, Events: len(items), ConflictingReferences: []string{}}
		observed := make(map[string]map[string]uint32)
		for _, row := range items {
			references := observed[row.Ref]
			if references == nil {
				references = make(map[string]uint32)
				observed[row.Ref] = references
			}
			key := fmt.Sprintf("%s/%d", row.Reader, *row.Units)
			references[key] = *row.Units
			at, _ := time.Parse("15:04", row.At)
			report.FurthestLeadMinutes = max(report.FurthestLeadMinutes, window-at.Hour()*60-at.Minute())
		}
		var lines []string
		for ref, events := range observed {
			if len(events) > 1 {
				report.ConflictingReferences = append(report.ConflictingReferences, ref)
			}
			report.DistinctObservations += len(events)
			for item, value := range events {
				if report.ObservedUnits > math.MaxUint64-uint64(value) {
					return nil, errors.New("observed total overflows")
				}
				report.ObservedUnits += uint64(value)
				lines = append(lines, fmt.Sprintf("%s/%s/%s\n", domain, ref, item))
			}
		}
		report.RepeatEvents = report.Events - report.DistinctObservations
		sort.Strings(report.ConflictingReferences)
		sort.Strings(lines)
		for _, row := range lines {
			manifest.WriteString(row)
		}
		output = append(output, report)
	}
	return map[string]any{"domainRollups": output, "intervalChecksum16": fmt.Sprintf("%04x", checksum([]byte(manifest.String())))}, nil
}

func wireSafe(value string) bool { return value != "" && !strings.ContainsAny(value, "/\n\r") }

func checksum(data []byte) uint16 {
	sum := uint32(0)
	for pos := 0; pos < len(data); pos += 2 {
		word := uint32(data[pos]) << 8
		if pos+1 < len(data) {
			word |= uint32(data[pos+1])
		}
		sum += word
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string `json:"name"`
		Stage    int    `json:"stage"`
		Document *batch `json:"document"`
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
