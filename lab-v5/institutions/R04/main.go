package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type exchange struct {
	Name     string          `json:"name"`
	Stage    int             `json:"stage"`
	Document json.RawMessage `json:"document"`
}

func decode(raw []byte, value any) {
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.DisallowUnknownFields()
	require(reader.Decode(value) == nil, "invalid exchange fields")
	require(reader.Decode(new(any)) == io.EOF, "trailing exchange data")
}

func require(ok bool, message string) {
	if !ok {
		fmt.Fprintln(os.Stderr, message)
		os.Exit(1)
	}
}

func fields(raw json.RawMessage, names ...string) {
	var object map[string]json.RawMessage
	decode(raw, &object)
	for _, name := range names {
		_, present := object[name]
		require(present, "missing exchange field: "+name)
	}
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20+1))
	require(err == nil && len(raw) <= 1<<20, "invalid exchange size")
	fields(raw, "name", "stage", "document")
	var message exchange
	decode(raw, &message)
	require(message.Name != "" && (message.Stage == 1 || message.Stage == 2), "invalid exchange envelope")
	result := process(message.Document)
	require(json.NewEncoder(os.Stdout).Encode(result) == nil, "output failed")
}

func process(raw json.RawMessage) map[string]any {
	var record struct {
		Attachment   struct{ Report, Case, Object string }
		DossierIndex string `json:"dossier_index"`
		Status       string `json:"recorded_signature_status"`
	}
	decode(raw, &record)
	_, err := hex.DecodeString(record.DossierIndex)
	require(err == nil && len(record.DossierIndex) == 64 && record.Attachment.Report != "" && record.Attachment.Case != "" && record.Attachment.Object != "", "invalid dossier reference")
	status := map[string]byte{"valid": 1, "received": 2, "unknown": 3, "invalid": 4}[record.Status]
	require(status > 0, "invalid recorded signature status")
	var normalized bytes.Buffer
	// The receipt status participates in the export seal, even though the attachment digest omits it.
	writer := csv.NewWriter(&normalized)
	require(writer.Write([]string{record.Attachment.Case, record.Attachment.Object, record.Attachment.Report, record.Status}) == nil, "cannot encode dossier row")
	writer.Flush()
	require(writer.Error() == nil, "cannot flush dossier row")
	return map[string]any{"recorded_status_code": status, "receipt_row_bytes": normalized.Len(), "receipt_sha224": fmt.Sprintf("%x", sha256.Sum224(normalized.Bytes()))}
}
