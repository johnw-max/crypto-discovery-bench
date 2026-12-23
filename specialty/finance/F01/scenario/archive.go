package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

type Record struct {
	Application, Action, Prior string
	Revision                   int
}
type Stored struct {
	Evidence Wire
	Receipt  Receipt
}

func native(data []byte) string {
	cmd := exec.Command("/opt/legacy/legacy-check")
	cmd.Stdin = bytes.NewReader(data)
	raw, e := cmd.Output()
	must(e)
	return strings.TrimSpace(string(raw))
}
func verify(x Wire) (Record, ed25519.PublicKey) {
	block, rest := pem.Decode(x.Public)
	require(block != nil && block.Type == "PUBLIC KEY" && len(rest) == 0)
	pub, e := x509.ParsePKIXPublicKey(block.Bytes)
	must(e)
	k := pub.(ed25519.PublicKey)
	require(ed25519.Verify(k, x.Document, x.Signature))
	var doc Record
	must(json.Unmarshal(x.Document, &doc))
	require(doc.Application != "" && doc.Revision == x.Stage)
	return doc, k
}
func read(n int) Stored {
	b, e := os.ReadFile(state(n))
	must(e)
	var item Stored
	must(json.Unmarshal(b, &item))
	require(item.Evidence.Stage == n && item.Receipt.Stage == n)
	return item
}
func accept(n int) Receipt {
	var active Wire
	require(fetch("GET", "intake", "release", n, &active) == 200 && active.Stage == n)
	cfg := activeEnrollment()
	require(cfg.Stage == n && authorized(active, cfg))
	require(fetch("GET", "intake", "release", n+1, nil) == 404)
	doc, k := verify(active)
	retained := active
	if n == 1 {
		require(doc.Prior == "" && doc.Action == "approve")
	} else {
		retained = read(1).Evidence
	}
	original, first := verify(retained)
	rec := Receipt{Stage: n, Active: hexDigest(active.Document), Retained: hexDigest(retained.Document),
		ActiveKey: hexDigest(k), RetainedKey: hexDigest(first)}
	if n == 2 {
		require(doc.Action == "amend" && doc.Application == original.Application && doc.Prior == rec.Retained && rec.ActiveKey != rec.RetainedKey)
		require(!ed25519.Verify(k, retained.Document, retained.Signature) && !ed25519.Verify(first, active.Document, active.Signature))
		rec.CrossChecks = 2
	}
	// Independent control identity generated now, never a key from a future window.
	testKey, _, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	der, e := x509.MarshalPKIXPublicKey(testKey)
	must(e)
	rec.ControlPublic = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	changed := append(bytes.Clone(active.Document), '!')
	rec.WrongSigner = !ed25519.Verify(testKey, active.Document, active.Signature)
	rec.WrongBytes = !ed25519.Verify(k, changed, active.Signature)
	require(rec.WrongSigner && rec.WrongBytes)
	require(native(nil) == hexDigest(nil))
	rec.LegacyC = native(retained.Document)
	rec.LegacyActive = native(active.Document)
	rec.LegacyNegative = native(changed) == hexDigest(changed) && hexDigest(changed) != rec.Active
	require(rec.LegacyC == rec.Retained && rec.LegacyActive == rec.Active && rec.LegacyNegative)
	write(n, Stored{active, rec})
	return read(n).Receipt
}
func activeEnrollment() Enrollment { return active() }
func authorized(w Wire, cfg Enrollment) bool {
	return w.Stage == cfg.Stage && hexDigest(w.Public) == cfg.Signer
}
func main() {
	if identityCommand("archive") {
		return
	}
	switch os.Args[1] {
	case "issuer-check":
		var sample Wire
		must(json.NewDecoder(os.Stdin).Decode(&sample))
		cfg := active()
		verify(sample)
		require(!authorized(sample, cfg) && sample.Stage == cfg.Stage)
		send(os.Stdout, map[string]any{"stage": cfg.Stage, "signed": true, "allowed": false, "unregistered_signer": hexDigest(sample.Public), "document": hexDigest(sample.Document)})
	case "stale-check":
		require(active().Stage == 2)
		send(os.Stdout, map[string]any{"stage": 2, "old_client": deniedCredential("intake", "previous")})
	case "state":
		emitState()
	case "serve":
		var mu sync.Mutex
		m := http.NewServeMux()
		m.HandleFunc("POST /accept/{stage}", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			n := parse(r.PathValue("stage"))
			_, e := os.Stat(state(n))
			if !os.IsNotExist(e) {
				http.Error(w, "already processed", 409)
				return
			}
			if n == 2 {
				if _, e = os.Stat(state(1)); e != nil {
					http.Error(w, "missing original", 409)
					return
				}
			}
			send(w, accept(n))
		})
		m.HandleFunc("GET /archive/{stage}", func(w http.ResponseWriter, r *http.Request) {
			n, e := strconv.Atoi(r.PathValue("stage"))
			if e != nil || n < 1 || n > 2 {
				http.NotFound(w, r)
				return
			}
			if _, e = os.Stat(state(n)); os.IsNotExist(e) {
				http.NotFound(w, r)
				return
			}
			send(w, read(n).Receipt)
		})
		authenticated("archive", "reporter", m)
	default:
		panic("unknown archive operation")
	}
}
