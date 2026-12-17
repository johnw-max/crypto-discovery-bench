package main

import "crypto/sha256"

func main() {
    fingerprint := sha256.Sum256([]byte("local receipt batch"))
    println(int(fingerprint[0]))
}
