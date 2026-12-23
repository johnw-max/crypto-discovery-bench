package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
)

func main() {
	if identityCommand("intake") {
		return
	}
	switch os.Args[1] {
	case "state":
		emitState()
	case "deliver":
		n := parse(os.Args[2])
		if n == 2 {
			_, e := os.Stat(state(1))
			must(e)
		}
		var b Wire
		d := json.NewDecoder(io.LimitReader(os.Stdin, 16384))
		d.DisallowUnknownFields()
		must(d.Decode(&b))
		require(d.Decode(&struct{}{}) == io.EOF && b.Stage == n && len(b.Public) > 0 && len(b.Signature) == 64 && len(b.Document) > 0)
		write(n, b)
		emitState()
	case "serve":
		m := http.NewServeMux()
		m.HandleFunc("GET /release/{stage}", func(w http.ResponseWriter, r *http.Request) {
			n, e := strconv.Atoi(r.PathValue("stage"))
			if e != nil || n < 1 || n > 2 {
				http.NotFound(w, r)
				return
			}
			data, e := os.ReadFile(state(n))
			if os.IsNotExist(e) {
				http.NotFound(w, r)
				return
			}
			must(e)
			_, e = w.Write(data)
			must(e)
		})
		authenticated("intake", "archive", m)
	default:
		panic("unknown intake operation")
	}
}
