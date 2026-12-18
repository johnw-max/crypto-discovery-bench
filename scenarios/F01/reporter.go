// An independent one-shot reporting job, started once per ready window.
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"time"
)

func same(a, b Receipt) bool {
	x, e := json.Marshal(a)
	must(e)
	y, e := json.Marshal(b)
	must(e)
	return bytes.Equal(x, y)
}
func main() {
	if identityCommand("reporter") {
		return
	}
	n := parse(os.Args[1])
	for i := 0; i < 600; i++ {
		if _, e := os.Stat("/identity/current"); e == nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	require(active().Stage == n)
	noCert := deniedCredential("archive", "none")
	wrongRole := fetch("GET", "intake", "release", n, nil)
	require(wrongRole == 403)
	var published, stored Receipt
	before := fetch("GET", "archive", "archive", n, nil)
	require(before == 404)
	require(fetch("POST", "archive", "accept", n, &published) == 200)
	require(fetch("GET", "archive", "archive", n, &stored) == 200)
	require(same(published, stored) && stored.Stage == n && stored.LegacyNegative && stored.WrongSigner && stored.WrongBytes)
	require(stored.LegacyActive == stored.Active && stored.LegacyC == stored.Retained)
	duplicate := fetch("POST", "archive", "accept", n, nil)
	require(duplicate == 409)
	if n == 1 {
		require(stored.Active == stored.Retained && stored.ActiveKey == stored.RetainedKey && stored.CrossChecks == 0)
	} else {
		var original Receipt
		require(fetch("GET", "archive", "archive", 1, &original) == 200)
		require(stored.Active != original.Active && stored.Retained == original.Active && stored.RetainedKey == original.ActiveKey && stored.CrossChecks == 2)
	}
	// Only the archive identity may fetch the intake; it verified the future 404 as part of accept.

	futureArchive := fetch("GET", "archive", "archive", n+1, nil)
	require(futureArchive == 404)
	report := map[string]any{"reporter": "per-window inspection", "receipt": stored, "before": before, "duplicate": duplicate,
		"next_stage": n + 1, "next_archive": futureArchive}

	send(os.Stdout, map[string]any{"report": report, "reporter_links": links(), "missing_certificate": noCert, "wrong_role": wrongRole})
}
