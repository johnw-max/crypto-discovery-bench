package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

type session struct {
	Terminal string
	Time     string
	Ingress  string
}
type upload struct {
	Region           string
	Connection       uint16
	Batch            string
	Format           uint16
	ConnectionRecord *session
}
type uploadFeed struct{ Packages []upload }
type terminalTotals struct {
	Region        string         `json:"region"`
	Terminal      string         `json:"terminal"`
	Formats       []uint16       `json:"formats"`
	PeakPerMinute int            `json:"peakPerMinute"`
	IngressCounts map[string]int `json:"ingressCounts"`
}

func process(data uploadFeed) (any, error) {
	if data.Packages == nil {
		return nil, errors.New("missing upload list")
	}
	groups := make(map[[2]string][]upload)
	unbound := 0
	for _, item := range data.Packages {
		if !safeField(item.Region) || !safeField(item.Batch) || item.Connection == 0 || item.Format == 0 {
			return nil, errors.New("invalid upload descriptor")
		}
		if item.ConnectionRecord == nil {
			unbound++
			continue
		}
		link := item.ConnectionRecord
		if _, err := time.Parse("15:04", link.Time); err != nil || !safeField(link.Terminal) || !safeField(link.Ingress) {
			return nil, errors.New("invalid ingress record")
		}
		key := [2]string{item.Region, link.Terminal}
		groups[key] = append(groups[key], item)
	}
	keys := make([][2]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	totals := make([]terminalTotals, 0, len(groups))
	directory := adler32.New()
	for _, key := range keys {
		group := groups[key]
		formats := make(map[uint16]bool)
		minutes := make(map[string]int)
		tot := terminalTotals{Region: key[0], Terminal: key[1], IngressCounts: make(map[string]int)}
		rows := make([]string, 0, len(group))
		for _, pkg := range group {
			link := pkg.ConnectionRecord
			tot.IngressCounts[link.Ingress]++
			formats[pkg.Format] = true
			minutes[link.Time]++
			tot.PeakPerMinute = max(tot.PeakPerMinute, minutes[link.Time])
			rows = append(rows, fmt.Sprintf("%s\t%s\t%s\t%d\t%s\t%d\t%s\n", key[0], key[1], link.Time, pkg.Connection, pkg.Batch, pkg.Format, link.Ingress))
		}
		for format := range formats {
			tot.Formats = append(tot.Formats, format)
		}
		sort.Slice(tot.Formats, func(i, j int) bool { return tot.Formats[i] < tot.Formats[j] })
		sort.Strings(rows)
		for _, row := range rows {
			io.WriteString(directory, row)
		}
		totals = append(totals, tot)
	}
	return map[string]any{"terminals": totals, "withoutIngressRecord": unbound, "ingressDirectoryAdler32": fmt.Sprintf("%08x", directory.Sum32())}, nil
}

func safeField(value string) bool { return value != "" && !strings.ContainsAny(value, "\t\r\n") }

func run(input io.Reader) error {
	var exchange struct {
		Name     string      `json:"name"`
		Stage    int         `json:"stage"`
		Document *uploadFeed `json:"document"`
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
