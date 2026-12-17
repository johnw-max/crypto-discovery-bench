package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"time"
)

type qualityEnvelope struct {
	RecordText     string
	RecordChecksum string
}
type qualityRecord struct {
	Line        string
	Package     string
	ReconnectAt string
	Inspection  *string
}

func process(data qualityEnvelope) (any, error) {
	digest := sha512.Sum512([]byte(data.RecordText))
	want, err := hex.DecodeString(data.RecordChecksum)
	if err != nil || !bytes.Equal(want, digest[:]) {
		return nil, errors.New("record checksum does not match bytes")
	}
	var record qualityRecord
	if err := json.Unmarshal([]byte(data.RecordText), &record); err != nil {
		return nil, err
	}
	if record.Line == "" || record.Package == "" || (record.Inspection != nil && *record.Inspection == "") {
		return nil, errors.New("invalid metrology record")
	}
	hour, err := time.Parse("15:04", record.ReconnectAt)
	if err != nil {
		return nil, err
	}
	minute := hour.Hour()*60 + hour.Minute()
	wire := binary.LittleEndian.AppendUint16(nil, uint16(minute))
	wire = appendField(wire, record.Line)
	wire = appendField(wire, record.Package)
	presence := byte(0)
	if record.Inspection != nil {
		presence = 1
		wire = appendField(wire, *record.Inspection)
	}
	wire = append(wire, presence)
	return map[string]any{"reconnectMinute": minute, "inspectionRecorded": presence == 1, "recordUTF8Bytes": len(data.RecordText), "compactRecord": base64.RawStdEncoding.EncodeToString(wire), "recordCRC32": fmt.Sprintf("%08x", crc32.ChecksumIEEE(wire))}, nil
}

func appendField(wire []byte, field string) []byte {
	wire = binary.AppendUvarint(wire, uint64(len(field)))
	return append(wire, field...)
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string           `json:"name"`
		Stage    int              `json:"stage"`
		Document *qualityEnvelope `json:"document"`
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
