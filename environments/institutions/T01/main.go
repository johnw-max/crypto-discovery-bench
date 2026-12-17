package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"time"
)

type notice struct {
	Region    string
	Policy    string
	Revision  string
	Opened    string
	Agreement string
}
type noticeBook struct{ PolicyNotice map[string]notice }
type policyGroup struct {
	Region          string         `json:"region"`
	Policy          string         `json:"policy"`
	Sessions        []string       `json:"sessions"`
	AgreementCounts map[string]int `json:"agreementCounts"`
	FirstMinute     int            `json:"firstMinute"`
	LastMinute      int            `json:"lastMinute"`
}

func process(data noticeBook) (any, error) {
	if data.PolicyNotice == nil {
		return nil, errors.New("missing policy notice")
	}
	byPolicy := make(map[[2]string]*policyGroup)
	revisions := make(map[[2]string]map[string]bool)
	for session, row := range data.PolicyNotice {
		at, err := time.Parse("15:04", row.Opened)
		revision, e2 := hex.DecodeString(row.Revision)
		if err != nil || e2 != nil || len(revision) != 32 || session == "" || row.Policy == "" || row.Region == "" || row.Agreement == "" {
			return nil, errors.New("invalid policy session")
		}
		minute := at.Hour()*60 + at.Minute()
		scope := [2]string{row.Region, row.Policy}
		bucket := byPolicy[scope]
		if bucket == nil {
			bucket = &policyGroup{Region: row.Region, Policy: row.Policy, AgreementCounts: make(map[string]int), FirstMinute: minute, LastMinute: minute}
			byPolicy[scope] = bucket
			revisions[scope] = make(map[string]bool)
		}
		bucket.Sessions = append(bucket.Sessions, session)
		bucket.AgreementCounts[row.Agreement]++
		bucket.FirstMinute = min(bucket.FirstMinute, minute)
		bucket.LastMinute = max(bucket.LastMinute, minute)
		revisions[scope][hex.EncodeToString(revision)] = true
	}
	scopes := make([][2]string, 0, len(byPolicy))
	for scope := range byPolicy {
		scopes = append(scopes, scope)
	}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i][0] != scopes[j][0] {
			return scopes[i][0] < scopes[j][0]
		}
		return scopes[i][1] < scopes[j][1]
	})
	ledger := crc32.New(crc32.MakeTable(crc32.Koopman))
	output := make([]policyGroup, 0, len(byPolicy))
	mixedRevisionGroups := 0
	for _, scope := range scopes {
		bucket := byPolicy[scope]
		sort.Strings(bucket.Sessions)
		if len(revisions[scope]) > 1 {
			mixedRevisionGroups++
		}
		for _, session := range bucket.Sessions {
			row := data.PolicyNotice[session]
			for _, value := range []string{session, row.Region, row.Policy, row.Opened, row.Agreement} {
				ledger.Write(binary.BigEndian.AppendUint32(nil, uint32(len(value))))
				io.WriteString(ledger, value)
			}
		}
		output = append(output, *bucket)
	}
	return map[string]any{"policyGroups": output, "mixedRevisionGroups": mixedRevisionGroups, "sessionLedgerCRC32K": fmt.Sprintf("%08x", ledger.Sum32())}, nil
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string      `json:"name"`
		Stage    int         `json:"stage"`
		Document *noticeBook `json:"document"`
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
