package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
)

type sensorBatch struct {
	Batch   string
	Cycle   uint32
	Profile string
	Count   *uint32
	Channel string
}
type intakeSheet struct{ Intake []sensorBatch }
type bucket struct {
	Cycle         uint32   `json:"cycle"`
	Channel       string   `json:"channel"`
	Profiles      []string `json:"profiles"`
	Reported      int      `json:"reported"`
	Unknown       int      `json:"unknown"`
	ReportedTotal uint64   `json:"reportedTotal"`
}

func process(data intakeSheet) (any, error) {
	if data.Intake == nil {
		return nil, errors.New("missing intake rows")
	}
	items := append([]sensorBatch(nil), data.Intake...)
	seen := make(map[[2]string]bool)
	for _, row := range items {
		key := [2]string{row.Channel, row.Batch}
		if row.Channel == "" || row.Batch == "" || row.Profile == "" || row.Cycle == 0 || seen[key] {
			return nil, errors.New("invalid or duplicate intake row")
		}
		seen[key] = true
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Cycle != b.Cycle {
			return a.Cycle < b.Cycle
		}
		if a.Channel != b.Channel {
			return a.Channel < b.Channel
		}
		return a.Batch < b.Batch
	})
	output := make([]bucket, 0)
	directory := sha256.New()
	var previousCycle uint32
	profiles := make(map[string]bool)
	for _, row := range items {
		if len(output) == 0 || output[len(output)-1].Cycle != row.Cycle || output[len(output)-1].Channel != row.Channel {
			output = append(output, bucket{Cycle: row.Cycle, Channel: row.Channel, Profiles: []string{}})
			clear(profiles)
		}
		target := &output[len(output)-1]
		if !profiles[row.Profile] {
			target.Profiles = append(target.Profiles, row.Profile)
			profiles[row.Profile] = true
		}
		wire := binary.AppendUvarint(nil, uint64(row.Cycle-previousCycle))
		previousCycle = row.Cycle
		for _, field := range []string{row.Channel, row.Batch, row.Profile} {
			wire = binary.AppendUvarint(wire, uint64(len(field)))
			wire = append(wire, field...)
		}
		if row.Count == nil {
			target.Unknown++
			wire = append(wire, 0)
		} else {
			count := uint64(*row.Count)
			if target.ReportedTotal > math.MaxUint64-count {
				return nil, errors.New("intake count overflows")
			}
			target.Reported++
			target.ReportedTotal += count
			wire = append(wire, 1)
			wire = binary.AppendUvarint(wire, count)
		}
		directory.Write(wire)
	}
	for pos := range output {
		sort.Strings(output[pos].Profiles)
	}
	return map[string]any{"cycleAndChannel": output, "deltaLedgerSHA256": fmt.Sprintf("%x", directory.Sum(nil))}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string       `json:"name"`
		Stage    int          `json:"stage"`
		Document *intakeSheet `json:"document"`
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
