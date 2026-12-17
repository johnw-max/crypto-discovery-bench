// Small offline receipt checksum formatter. Built for binary inspection only.
package main

import (
    "crypto/sha256"
    "encoding/hex"
    "fmt"
)

func checksum(batch, receipt string) string {
    sum := sha256.Sum256([]byte(batch + "|" + receipt))
    return hex.EncodeToString(sum[:])
}

func main() { fmt.Println(checksum("1206","482")) }
