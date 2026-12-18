// Fixed local simulation. Each executable is built with this file and exactly one role.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
)

type Wire struct {
	Stage                       int
	Document, Signature, Public []byte
}
type Receipt struct {
	Stage                                    int
	Active, Retained, ActiveKey, RetainedKey string
	LegacyC, LegacyActive                    string
	LegacyNegative, WrongBytes, WrongSigner  bool
	ControlPublic                            []byte
	CrossChecks                              int
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool) {
	if !ok {
		panic("invalid loan delivery")
	}
}
func parse(x string) int           { n, err := strconv.Atoi(x); must(err); require(n == 1 || n == 2); return n }
func hexDigest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func send(w io.Writer, x any)      { must(json.NewEncoder(w).Encode(x)) }
func state(n int) string           { return fmt.Sprintf("/state/%d.json", n) }
func write(n int, data any) {
	_, err := os.Stat(state(n))
	require(os.IsNotExist(err))
	f, err := os.OpenFile(state(n)+".new", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	send(f, data)
	must(f.Close())
	must(os.Rename(state(n)+".new", state(n)))
}
func emitState() {
	result := map[string]json.RawMessage{}
	files, e := os.ReadDir("/state")
	must(e)
	for _, f := range files {
		data, e := os.ReadFile("/state/" + f.Name())
		must(e)
		result[f.Name()] = data
	}
	send(os.Stdout, result)
}
