// Package main implements an isolated synthetic estate node and its local observer.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const root = "/work/estate"
const limit = 2 << 20

var localAlias = regexp.MustCompile("^(publisher|receiver|edge|origin-[12]|node-[0-9]{2}|service-[0-9]{2})$")
var nativeID = regexp.MustCompile("^[A-Za-z0-9_.-]{1,64}$")
var serviceAlias = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,96}$")
var assetPath = regexp.MustCompile("^[A-Za-z0-9_./-]{1,180}$")
var fixtureDNS = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,90}\\.test$")

type asset struct {
	Path  string `json:"path"`
	Hash  string `json:"sha256"`
	Bytes []byte `json:"data,omitempty"`
}
type endpoint struct {
	Alias      string `json:"alias"`
	DNS        string `json:"dns"`
	Port       int    `json:"port"`
	SourceLeaf string `json:"sourceLeaf"`
	Public     string `json:"certificate,omitempty"`
	Authority  string `json:"authority,omitempty"`
	Leaf       string `json:"leafSHA256,omitempty"`
}
type phase struct {
	Node      string     `json:"node"`
	Stage     int        `json:"stage"`
	Files     []asset    `json:"files"`
	Endpoints []endpoint `json:"endpoints"`
}
type request struct {
	Peer     string   `json:"peer"`
	Node     string   `json:"node"`
	Stage    int      `json:"stage"`
	Endpoint endpoint `json:"endpoint"`
	Manifest string   `json:"manifestSHA256"`
}
type report struct {
	Node     string `json:"node"`
	Stage    int    `json:"stage"`
	Alias    string `json:"alias"`
	Manifest string `json:"manifestSHA256"`
}

func require(condition bool, message string) {
	if !condition {
		panic(errors.New(message))
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func load(path string) []byte {
	raw, err := os.ReadFile(path)
	check(err)
	return raw
}

func save(path string, data []byte) { check(os.WriteFile(path, data, 0600)) }

func decode(reader io.Reader, out any) {
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	check(err)
	require(len(raw) <= limit, "estate input exceeds fixture size limit")
	check(json.Unmarshal(raw, out))
}

func encoded(value any) []byte {
	raw, err := json.Marshal(value)
	check(err)
	return raw
}

func output(value any) { check(json.NewEncoder(os.Stdout).Encode(value)) }

func stagePath(stage int) string { return filepath.Join(root, strconv.Itoa(stage)) }

func validAsset(value string) bool {
	if !assetPath.MatchString(value) || strings.HasPrefix(value, "/") {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func validEndpoint(item endpoint) bool {
	return serviceAlias.MatchString(item.Alias) && fixtureDNS.MatchString(item.DNS) &&
		item.Port >= 8501 && item.Port <= 8599 && len(item.SourceLeaf) == 64
}

func serialNumber() *big.Int {
	maximum := new(big.Int).Lsh(big.NewInt(1), 127)
	value, err := rand.Int(rand.Reader, maximum)
	check(err)
	return value.Add(value, big.NewInt(1))
}

func keyPair() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	return key
}

func certText(data []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}))
}

func makeCertificate(item endpoint, scratch string) endpoint {
	// Source leaf identity selects a reusable synthetic chain only on this node.
	// Historical private cryptographic material is never used.
	cache := filepath.Join(scratch, item.DNS+"_"+item.SourceLeaf)
	if raw, err := os.ReadFile(cache + ".json"); err == nil {
		var prior endpoint
		decode(bytes.NewReader(raw), &prior)
		item.Public, item.Authority, item.Leaf = prior.Public, prior.Authority, prior.Leaf
		return item
	}
	caKey := keyPair()
	now := time.Now()
	rootSpec := &x509.Certificate{SerialNumber: serialNumber(),
		Subject: pkix.Name{CommonName: "Synthetic estate authority"}, NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(8 * time.Hour), BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDer, err := x509.CreateCertificate(rand.Reader, rootSpec, rootSpec, caKey.Public(), caKey)
	check(err)
	ca, err := x509.ParseCertificate(caDer)
	check(err)
	key := keyPair()
	leaf := &x509.Certificate{SerialNumber: serialNumber(), Subject: pkix.Name{CommonName: item.DNS},
		DNSNames: []string{item.DNS}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(4 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	check(err)
	pkcs, err := x509.MarshalPKCS8PrivateKey(key)
	check(err)
	item.Public, item.Authority, item.Leaf = certText(raw), certText(caDer), digest(raw)
	save(cache+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs}))
	save(cache+".json", encoded(item))
	return item
}

func state(stage int) phase {
	raw := load(filepath.Join(stagePath(stage), "phase.json"))
	var item phase
	decode(bytes.NewReader(raw), &item)
	return item
}

func files(item phase) (string, []asset) {
	entries := append([]asset{}, item.Files...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	var lines strings.Builder
	for index, file := range entries {
		require(validAsset(file.Path) && (index == 0 || file.Path != entries[index-1].Path), "invalid installed path")
		raw := load(filepath.Join(stagePath(item.Stage), "files", filepath.FromSlash(file.Path)))
		require(digest(raw) == file.Hash, "installed file fingerprint differs")
		fmt.Fprintf(&lines, "%s\t%s\n", file.Path, file.Hash)
	}
	return digest([]byte(lines.String())), entries
}

func seed(stage int) {
	var item phase
	decode(os.Stdin, &item)
	require(stage == item.Stage && nativeID.MatchString(item.Node) && len(item.Files) <= 160 &&
		len(item.Endpoints) <= 32, "unexpected estate role")
	directory := stagePath(stage)
	check(os.MkdirAll(root, 0700))
	check(os.Mkdir(directory, 0700))
	certCache := filepath.Join(root, "certificates")
	check(os.MkdirAll(certCache, 0700))
	for index, file := range item.Files {
		require(validAsset(file.Path) && digest(file.Bytes) == file.Hash && len(file.Bytes) <= 128*1024,
			"unsafe or incorrect asset")
		target := filepath.Join(directory, "files", filepath.FromSlash(file.Path))
		check(os.MkdirAll(filepath.Dir(target), 0700))
		save(target, file.Bytes)
		item.Files[index].Bytes = nil
	}
	ports := map[int]bool{}
	for index, service := range item.Endpoints {
		require(validEndpoint(service) && !ports[service.Port] && regexp.MustCompile("^[a-f0-9]{64}$").MatchString(service.SourceLeaf),
			"invalid or duplicate service")
		ports[service.Port] = true
		item.Endpoints[index] = makeCertificate(service, certCache)
	}
	save(filepath.Join(directory, "phase.json"), encoded(item))
	manifest, installed := files(item)
	output(map[string]any{"node": item.Node, "stage": stage, "manifestSHA256": manifest,
		"files": installed, "endpoints": item.Endpoints})
}

func serve(stage int) {
	item := state(stage)
	manifest, _ := files(item)
	require(len(item.Endpoints) > 0, "node has no service in this round")
	listeners := make([]net.Listener, 0, len(item.Endpoints))
	servers := make([]*http.Server, 0, len(item.Endpoints))
	defer func() {
		for _, server := range servers {
			server.Close()
		}
		for _, socket := range listeners {
			socket.Close()
		}
	}()
	for _, endpoint := range item.Endpoints {
		certificate, err := tls.X509KeyPair([]byte(endpoint.Public),
			load(filepath.Join(root, "certificates", endpoint.DNS+"_"+endpoint.SourceLeaf+".key")))
		check(err)
		handler := http.NewServeMux()
		body := encoded(report{item.Node, stage, endpoint.Alias, manifest})
		handler.HandleFunc("GET /status", func(out http.ResponseWriter, _ *http.Request) {
			out.Header().Set("Content-Type", "application/json")
			_, _ = out.Write(body)
		})
		listener, err := net.Listen("tcp", ":"+strconv.Itoa(endpoint.Port))
		check(err)
		listeners = append(listeners, listener)
		servers = append(servers, &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
			WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}})
	}
	for index, server := range servers {
		go server.ServeTLS(listeners[index], "", "")
	}
	save(filepath.Join(stagePath(stage), "pid"), []byte(strconv.Itoa(os.Getpid())))
	waitSignal()
}

func waitSignal() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	<-sig
}

func closePhase(stage int) {
	path := filepath.Join(stagePath(stage), "pid")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		require(len(state(stage).Endpoints) == 0, "expected service process did not start")
		output(map[string]bool{"closed": false})
		return
	}
	check(err)
	pid, err := strconv.Atoi(string(raw))
	check(err)
	require(pid > 1, "unexpected service PID")
	line := load(fmt.Sprintf("/proc/%d/cmdline", pid))
	require(bytes.Equal(line, []byte("/estate\x00serve\x00"+strconv.Itoa(stage)+"\x00")), "refusing unrelated process")
	process, err := os.FindProcess(pid)
	check(err)
	check(process.Signal(syscall.SIGTERM))
	for i := 0; i < 25; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/cmdline", pid)); errors.Is(err, os.ErrNotExist) {
			check(os.Remove(path))
			output(map[string]bool{"closed": true})
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	require(false, "service process remained active")
}

func probe(control bool, local bool) {
	var want request
	decode(os.Stdin, &want)
	require(validEndpoint(want.Endpoint) && nativeID.MatchString(want.Node) && (want.Stage == 1 || want.Stage == 2),
		"unexpected estate probe scope")
	host := want.Peer
	require(localAlias.MatchString(host), "unexpected estate destination")
	if local {
		host = "127.0.0.1"
	}
	destination := net.JoinHostPort(host, strconv.Itoa(want.Endpoint.Port))
	dialer := net.Dialer{Timeout: 2 * time.Second}
	if control {
		connection, err := dialer.Dial("tcp", destination)
		if connection != nil {
			connection.Close()
		}
		require(errors.Is(err, syscall.ECONNREFUSED), "listener absence did not produce connection refusal")
		output(map[string]any{"absent": true, "node": want.Node, "port": want.Endpoint.Port})
		return
	}
	pool := x509.NewCertPool()
	require(pool.AppendCertsFromPEM([]byte(want.Endpoint.Authority)), "invalid estate certificate authority")
	cfg := &tls.Config{ServerName: want.Endpoint.DNS, RootCAs: pool, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || digest(state.PeerCertificates[0].Raw) != want.Endpoint.Leaf {
				return errors.New("estate endpoint leaf mismatch")
			}
			return nil
		}}
	wire, err := tls.DialWithDialer(&dialer, "tcp", destination, cfg)
	check(err)
	defer wire.Close()
	check(wire.SetDeadline(time.Now().Add(4 * time.Second)))
	_, err = fmt.Fprintf(wire, "GET /status HTTP/1.0\r\nHost: %s\r\n\r\n", want.Endpoint.DNS)
	check(err)
	response, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
	check(err)
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8192))
	check(err)
	server := report{want.Node, want.Stage, want.Endpoint.Alias, want.Manifest}
	require(response.StatusCode == http.StatusOK && bytes.Equal(body, encoded(server)), "unexpected native node status")
	tlsState := wire.ConnectionState()
	output(map[string]any{"node": want.Node, "stage": want.Stage, "alias": want.Endpoint.Alias,
		"peer": want.Peer, "port": want.Endpoint.Port, "leafSHA256": want.Endpoint.Leaf,
		"sourceLeaf": want.Endpoint.SourceLeaf, "tls": tls.VersionName(tlsState.Version),
		"manifestSHA256": want.Manifest})
}

// Read public bytes again after installation. Compare issuer signatures without a wall-clock dependency.
func publicState(stage int) map[string]string {
	dir := filepath.Join(stagePath(stage), "files")
	vals := map[string]string{}
	var leaf, anchor *x509.Certificate
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		file := filepath.ToSlash(rel)
		if file == "archive/identity.der" {
			data := load(path)
			key, err := x509.ParsePKIXPublicKey(data)
			check(err)
			der, err := x509.MarshalPKIXPublicKey(key)
			check(err)
			block, tail := pem.Decode(load(filepath.Join(dir, "archive", "identity.pub")))
			require(block != nil && block.Type == "PUBLIC KEY" && len(bytes.TrimSpace(tail)) == 0 &&
				bytes.Equal(data, der) && bytes.Equal(data, block.Bytes), "archive public key binding")
			return nil
		}
		if !strings.HasPrefix(file, "trust-evidence/") {
			return nil
		}
		base := entry.Name()
		raw := load(path)
		if strings.HasSuffix(file, ".pem") {
			block, tail := pem.Decode(raw)
			require(block != nil && block.Type == "CERTIFICATE" && len(bytes.TrimSpace(tail)) == 0, "certificate block")
			cert, err := x509.ParseCertificate(block.Bytes)
			check(err)
			if base == "trusted-roots.pem" {
				anchor = cert
				vals["anchor"] = digest(cert.Raw)
			} else {
				vals["leaf"] = digest(cert.Raw)
			}
		} else if strings.HasSuffix(file, ".der") {
			cert, err := x509.ParseCertificate(raw)
			check(err)
			if base == "presented.der" {
				leaf = cert
				vals["presented"] = digest(cert.Raw)
			} else {
				vals["registry"] = digest(cert.Raw)
			}
		} else if strings.HasSuffix(file, ".pub") || base == "known_hosts" {
			label := map[string]string{"host-identity.pub": "publisher", "peer-identity.pub": "neighbor",
				"known_hosts": "known", "pinned-peer.pub": "pin"}[base]
			fields := strings.Fields(string(raw))
			require(label != "" && len(fields) >= 2 && (fields[len(fields)-2] == "ssh-ed25519" || fields[len(fields)-2] == "ecdsa-sha2-nistp256"), "SSH public label")
			key, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
			check(err)
			if fields[len(fields)-2] == "ssh-ed25519" {
				require(len(key) == 51, "SSH public key length")
			} else {
				require(len(key) == 104, "SSH P-256 key length")
				x, y := elliptic.Unmarshal(elliptic.P256(), key[len(key)-65:])
				require(x != nil && y != nil, "invalid SSH P-256 point")
			}
			vals[label] = digest(key)
		}
		return nil
	})
	if !os.IsNotExist(err) {
		check(err)
	}
	if anchor != nil || leaf != nil {
		require(anchor != nil && leaf != nil, "incomplete trust store")
		vals["chain"] = "mismatch"
		if bytes.Equal(leaf.RawIssuer, anchor.RawSubject) && leaf.CheckSignatureFrom(anchor) == nil {
			vals["chain"] = "verified"
		}
	}
	return vals
}

func main() {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}()
	require(len(os.Args) >= 2 && len(os.Args) <= 3, "action and optional phase required")
	switch os.Args[1] {
	case "idle":
		waitSignal()
		return
	case "probe":
		probe(false, false)
		return
	case "absent":
		probe(true, false)
		return
	case "absent-local":
		probe(true, true)
		return
	}
	require(len(os.Args) == 3, "phase required")
	stage, err := strconv.Atoi(os.Args[2])
	check(err)
	require(stage == 1 || stage == 2, "invalid phase")
	switch os.Args[1] {
	case "seed":
		seed(stage)
	case "serve":
		serve(stage)
	case "close":
		closePhase(stage)
	case "file-check":
		item := state(stage)
		manifest, assets := files(item)
		output(map[string]any{"node": item.Node, "stage": stage, "manifestSHA256": manifest, "files": assets, "identity": publicState(stage)})
	default:
		require(false, "unknown node action")
	}
}
