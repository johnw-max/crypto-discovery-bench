package main

import (
	"bytes"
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

type checkedReceipt struct {
	VerificationNumber uint16
	Label              string
}
type journal struct {
	Batch   string            `json:"batch"`
	Receipt *checkedReceipt   `json:"checkedReceipt"`
	Notices []json.RawMessage `json:"notices"`
}

func process(data journal) (any, error) {
	date, err := time.Parse("01-02", data.Batch)
	if err != nil || data.Notices == nil {
		return nil, errors.New("invalid journal batch or notices")
	}
	var slot bytes.Buffer
	slot.WriteByte(byte(date.Month()))
	slot.WriteByte(byte(date.Day()))
	if data.Receipt == nil {
		slot.WriteByte(0)
	} else {
		if data.Receipt.Label == "" {
			return nil, errors.New("empty receipt label")
		}
		slot.WriteByte(1)
		slot.Write(binary.BigEndian.AppendUint16(nil, data.Receipt.VerificationNumber))
		slot.WriteString(data.Receipt.Label)
	}
	return map[string]any{"slotBytes": hex.EncodeToString(slot.Bytes()), "headerCRC32": checksum(slot.Bytes()), "noticeCount": len(data.Notices)}, nil
}

func checksum(data []byte) string {
	return hex.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(data)))
}

func run(input io.Reader) error {
	var exchange struct {
		Name     string   `json:"name"`
		Stage    int      `json:"stage"`
		Document *journal `json:"document"`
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
