// Package main is the static process for each isolated, synthetic fixture role.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const stateDir = "/work"
const indexPath = "/index"
const maxInput = 2 << 20

type credential struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	CA          string `json:"ca"`
	LeafSHA     string `json:"leafSHA256"`
	IssuerSHA   string `json:"issuerSHA256"`
	AnchorSHA   string `json:"anchorSHA256,omitempty"`
	SPKISHA     string `json:"spkiSHA256"`
	ServerName  string `json:"serverName,omitempty"`
}
type sourceEndpoint struct {
	Node string `json:"node"`
	DNS string `json:"dns"`
	Port int `json:"port"`
}
type profile struct {
	SourceEndpoint sourceEndpoint `json:"sourceEndpoint"`
	SourceLeaf string `json:"sourceLeaf"`
	Role       string
	Issuer     string
	Kid        string
	Leaf       string
	Alg        string
}
type caseConfig struct {
	Sender        string     `json:"sender"`
	Stage         int        `json:"stage"`
	Digest        string     `json:"sha256"`
	Role          string     `json:"role"`
	Peer          string     `json:"peer"`
	SigningPublic []byte     `json:"public"`
	Signature     []byte     `json:"signature"`
	ELF           string     `json:"elfSHA256"`
	Payload       []byte     `json:"payload"`
	TLS           credential `json:"tls"`
	Upstream      credential `json:"upstream"`
	RelayDisabled bool `json:"relayDisabled,omitempty"`
}

type peerReceipt struct {
	Peer      string `json:"peer"`
	Leaf      string `json:"leafSHA256"`
	Version   string `json:"tls"`
	Cipher    string `json:"cipher"`
	Status    int    `json:"status"`
	Bytes     int    `json:"bytes"`
	BodySHA   string `json:"bodySHA256"`
	Signature []byte `json:"signature,omitempty"`
	ChainDepth int `json:"chainDepth"`
}

func sha(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func failIf(condition bool, message string) {
	if condition {
		panic(errors.New(message))
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func read(path string) []byte {
	data, err := os.ReadFile(path)
	check(err)
	return data
}

func write(path string, data []byte) { check(os.WriteFile(path, data, 0600)) }

func limited(reader io.Reader) ([]byte, error) {
	value, err := io.ReadAll(io.LimitReader(reader, maxInput+1))
	if len(value) > maxInput {
		return nil, errors.New("fixture message exceeds size limit")
	}
	return value, err
}

func stdin(value any) {
	raw, err := limited(os.Stdin)
	check(err)
	check(json.Unmarshal(raw, value))
}

func encode(value any) []byte {
	raw, err := json.Marshal(value)
	check(err)
	return raw
}

func printJSON(value any) { check(json.NewEncoder(os.Stdout).Encode(value)) }

func knownPeer(value string) bool { return value == "publisher" || value == "relay" }

func stageDir(stage int) string { return filepath.Join(stateDir, fmt.Sprintf("round-%d", stage)) }
func port(stage int) string     { return strconv.Itoa(8440 + stage) }

var label = regexp.MustCompile("^[A-Za-z0-9_-]{1,32}$")
var errWrongRound = errors.New("wrong document round")
var errWrongPin = errors.New("unexpected peer leaf")
var errBadSignature = errors.New("invalid sender signature")

func envelope(raw []byte, cfg caseConfig) error {
	if sha(raw) != cfg.Digest {
		return errors.New("document fingerprint mismatch")
	}
	var packet struct {
		Name     string
		Stage    int
		Document map[string]any
	}
	if err := json.Unmarshal(raw, &packet); err != nil {
		return err
	}
	if packet.Stage != cfg.Stage {
		return errWrongRound
	}
	if packet.Name != cfg.Sender || packet.Document == nil {
		return errors.New("invalid document envelope")
	}
	return nil
}

func certPEM(raw []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
}

func caCert(name string, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	template := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(8 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if parent == nil {
		template.MaxPathLen = 1
		parent,parentKey=template,key
	} else {
		template.MaxPathLen,template.MaxPathLenZero=0,true
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	check(err)
	cert, err := x509.ParseCertificate(raw)
	check(err)
	return cert, key
}

func serial() *big.Int {
	upper := new(big.Int).Lsh(big.NewInt(1), 127)
	value, err := rand.Int(rand.Reader, upper)
	check(err)
	return value.Add(value, big.NewInt(1))
}

func serviceKey(algorithm string) crypto.Signer {
	if algorithm == "RSA" {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		check(err)
		return key
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	return key
}

func businessName(item profile) string {
	if item.SourceEndpoint.DNS == "" {
		failIf(item.SourceEndpoint.Node != "" || item.SourceEndpoint.Port != 0, "incomplete source endpoint")
		return item.Role
	}
	failIf(!regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,90}\.test$`).MatchString(item.SourceEndpoint.DNS) ||
		item.SourceEndpoint.Node == "" || item.SourceEndpoint.Port < 1 || item.SourceEndpoint.Port > 65535,
		"invalid source endpoint")
	return item.SourceEndpoint.DNS
}

func certificates(profiles []profile) []credential {
	failIf(len(profiles) > 4, "too many TLS profiles")
	type ca struct {
		root *x509.Certificate
		cert *x509.Certificate
		key  crypto.Signer
	}
	issuers := make(map[string]ca)
	keys := make(map[[2]string]crypto.Signer)
	leaves := make(map[profile]credential)
	shared := make(map[string]credential)
	names := make(map[string][]string)
	sourceCredentials := make(map[string][3]string)
	leafID := regexp.MustCompile("^[a-f0-9]{64}$")
	for _, item := range profiles {
		if item.SourceLeaf == "" {
			continue
		}
		failIf(!leafID.MatchString(item.SourceLeaf) || !knownPeer(item.Role), "invalid source certificate identity")
		identity := [3]string{item.Issuer,item.Kid,item.Alg}
		if old,ok := sourceCredentials[item.SourceLeaf]; ok { failIf(old!=identity,"inconsistent sealed source leaf credential") }
		sourceCredentials[item.SourceLeaf]=identity
		present := false
		for _, name := range names[item.SourceLeaf] {
			present = present || name == businessName(item)
		}
		if !present {
			names[item.SourceLeaf] = append(names[item.SourceLeaf], businessName(item))
		}
	}
	result := make([]credential, 0, len(profiles))
	for _, item := range profiles {
		failIf(!knownPeer(item.Role) || !label.MatchString(item.Issuer) || !label.MatchString(item.Kid) ||
			!label.MatchString(item.Leaf) || (item.Alg != "RSA" && item.Alg != "EC"), "invalid certificate profile")
		if item.SourceLeaf != "" {
			if cached, ok := shared[item.SourceLeaf]; ok {
				cached.ServerName = businessName(item)
				result = append(result, cached)
				continue
			}
		} else if cached, ok := leaves[item]; ok {
			result = append(result, cached)
			continue
		}
		parent, seen := issuers[item.Issuer]
		if !seen {
			root, rootKey := caCert("Synthetic fixture root "+item.Issuer,nil,nil)
			parent.root=root
			parent.cert, parent.key = caCert("Synthetic fixture issuing CA",root,rootKey)
			issuers[item.Issuer] = parent
		}
		keyID := [2]string{item.Kid, item.Alg}
		key, seen := keys[keyID]
		if !seen {
			key = serviceKey(item.Alg)
			keys[keyID] = key
		}
		dns := []string{businessName(item)}
		if item.SourceLeaf != "" {
			dns = names[item.SourceLeaf]
		}
		template := &x509.Certificate{
			SerialNumber: serial(), Subject: pkix.Name{CommonName: businessName(item)},
			DNSNames: dns, NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(4 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, key.Public(), parent.key)
		check(err)
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		check(err)
		spki, err := x509.MarshalPKIXPublicKey(key.Public())
		check(err)
		entry := credential{
			Certificate: certPEM(der)+certPEM(parent.cert.Raw), CA: certPEM(parent.root.Raw),
			Key:     string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
			LeafSHA: sha(der), IssuerSHA: sha(parent.cert.Raw), AnchorSHA: sha(parent.root.Raw), SPKISHA: sha(spki), ServerName: businessName(item),
		}
		if item.SourceLeaf == "" {
			leaves[item] = entry
		} else {
			shared[item.SourceLeaf] = entry
		}
		result = append(result, entry)
	}
	return result
}

func tlsConfig(tlsPeer credential, hostname string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(tlsPeer.CA)) {
		return nil, errors.New("invalid fixture authority")
	}
	return &tls.Config{
		RootCAs: pool, ServerName: hostname, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 2 || sha(state.PeerCertificates[0].Raw) != tlsPeer.LeafSHA {
				return errWrongPin
			}
			return nil
		},
	}, nil
}

func fetch(peer string, stage int, path string, tlsPeer credential, hostname string) ([]byte, peerReceipt, error) {
	var receipt peerReceipt
	if !knownPeer(peer) || stage < 1 || stage > 2 {
		return nil, receipt, errors.New("not a fixture service")
	}
	cfg, err := tlsConfig(tlsPeer, hostname)
	if err != nil {
		return nil, receipt, err
	}
	wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort(peer, port(stage)), cfg)
	if err != nil {
		return nil, receipt, err
	}
	defer wire.Close()
	if err := wire.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, receipt, err
	}
	if _, err := fmt.Fprintf(wire, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, peer); err != nil {
		return nil, receipt, err
	}
	res, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
	if err != nil {
		return nil, receipt, err
	}
	defer res.Body.Close()
	body, err := limited(res.Body)
	if err != nil {
		return nil, receipt, err
	}
	state := wire.ConnectionState()
	var signature []byte
	if res.StatusCode == 200 && strings.HasPrefix(path, "/document/") {
		signature, err = base64.StdEncoding.Strict().DecodeString(res.Header.Get("X-Fixture-Signature"))
		if err != nil || len(signature) != ed25519.SignatureSize {
			return nil, receipt, errors.New("network signature header missing or malformed")
		}
	}
	return body, peerReceipt{peer, sha(state.PeerCertificates[0].Raw), tls.VersionName(state.Version),
		tls.CipherSuiteName(state.CipherSuite), res.StatusCode, len(body), sha(body), signature, len(state.PeerCertificates)}, nil
}

func serve(stage int) {
	var cfg caseConfig
	check(json.Unmarshal(read(filepath.Join(stageDir(stage), "service.json")), &cfg))
	pair, err := tls.X509KeyPair([]byte(cfg.TLS.Certificate), []byte(cfg.TLS.Key))
	check(err)
	documentPath := fmt.Sprintf("/document/%d", stage)
	handler := http.NewServeMux()
	writeBody := func(writer http.ResponseWriter, body []byte) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(body)
	}
	handler.HandleFunc("GET /ready", func(writer http.ResponseWriter, request *http.Request) {
		writeBody(writer, encode(map[string]any{"role": cfg.Role, "stage": stage}))
	})
	handler.HandleFunc("GET "+documentPath, func(writer http.ResponseWriter, request *http.Request) {
		var raw, signature []byte
		if cfg.Role == "publisher" {
			var err error
			raw, err = os.ReadFile(filepath.Join(stageDir(stage), "document.json"))
			if err == nil {
				signature, err = os.ReadFile(filepath.Join(stageDir(stage), "signature"))
			}
			if err != nil {
				http.Error(writer, "fixture document unavailable", 503)
				return
			}
		} else {
			if cfg.RelayDisabled {
				http.NotFound(writer, request)
				return
			}
			var receipt peerReceipt
			var err error
			host := cfg.Upstream.ServerName
			if host == "" { host = "publisher" }
			raw, receipt, err = fetch("publisher", stage, documentPath, cfg.Upstream, host)
			if err != nil || receipt.Status != 200 || envelope(raw, cfg) != nil {
				http.Error(writer, "fixture publisher unavailable", 502)
				return
			}
			signature, receipt.Signature = receipt.Signature, nil
			if err := os.WriteFile(filepath.Join(stageDir(stage), "upstream.json"), encode(receipt), 0600); err != nil {
				http.Error(writer, "fixture receipt unavailable", 500)
				return
			}
		}
		if envelope(raw, cfg) != nil || len(signature) != ed25519.SignatureSize {
			http.Error(writer, "fixture document mismatch", 422)
			return
		}
		writer.Header().Set("X-Fixture-Signature", base64.StdEncoding.EncodeToString(signature))
		writeBody(writer, raw)
	})
	server := &http.Server{Addr: ":" + port(stage), Handler: handler, ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 4096, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: []string{"http/1.1"}},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	// Bind before publishing the PID; a readiness probe verifies the actual listener.
	listener, err := net.Listen("tcp", server.Addr)
	check(err)
	write(filepath.Join(stageDir(stage), "listener.pid"), []byte(strconv.Itoa(os.Getpid())))
	check(server.ServeTLS(listener, "", ""))
}

func closeListener(stage int) {
	path := filepath.Join(stageDir(stage), "listener.pid")
	pid, err := strconv.Atoi(string(read(path)))
	check(err)
	failIf(pid <= 1, "invalid service PID")
	cmd := read(fmt.Sprintf("/proc/%d/cmdline", pid))
	failIf(!bytes.Equal(cmd, []byte("/lab\x00serve\x00"+strconv.Itoa(stage)+"\x00")), "refusing unrelated process")
	process, err := os.FindProcess(pid)
	check(err)
	check(process.Signal(syscall.SIGTERM))
	for i := 0; i < 25; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/cmdline", pid)); errors.Is(err, os.ErrNotExist) {
			check(os.Remove(path))
			printJSON(map[string]bool{"closed": true})
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	failIf(true, "handoff listener remained active")
}

func invokeIndex(raw []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, indexPath)
	command.Stdin = bytes.NewReader(raw)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return output, fmt.Errorf("fixture executable returned %w", err)
	}
	if stderr.Len() > 0 {
		return output, errors.New("unexpected executable stderr")
	}
	return output, nil
}

func receive(raw []byte, cfg caseConfig, transport any) (any, error) {
	if err := envelope(raw, cfg); err != nil {
		return nil, err
	}
	if len(cfg.SigningPublic) != ed25519.PublicKeySize || !ed25519.Verify(cfg.SigningPublic, raw, cfg.Signature) {
		return nil, errBadSignature
	}
	if sha(read(indexPath)) != cfg.ELF {
		return nil, errors.New("fixture executable fingerprint mismatch")
	}
	start := time.Now()
	output, err := invokeIndex(raw)
	if err != nil {
		return nil, err
	}
	var record map[string]any
	if json.Unmarshal(output, &record) != nil || record == nil ||
		bytes.Count(bytes.TrimSpace(output), []byte{10}) != 0 || sha(read(indexPath)) != cfg.ELF {
		return nil, errors.New("invalid fixture executable output")
	}
	return map[string]any{"round": cfg.Stage, "documentSHA256": sha(raw), "signatureVerified": true,
		"index": json.RawMessage(output), "outputSHA256": sha(output), "elfSHA256": cfg.ELF,
		"durationNs": time.Since(start).Nanoseconds(), "transport": transport}, nil
}

func intake(action string, stage int) {
	var cfg caseConfig
	stdin(&cfg)
	failIf(cfg.Stage != stage, "command round differs")
	switch action {
	case "file", "negative-stage", "negative-signature":
		if action == "negative-signature" {
			failIf(len(cfg.Signature) != ed25519.SignatureSize, "missing signature control")
			cfg.Signature[0] ^= 1
		}
		result, err := receive(cfg.Payload, cfg, map[string]any{"type": "file", "bytes": len(cfg.Payload),
			"bodySHA256": sha(cfg.Payload)})
		if action == "negative-stage" {
			failIf(!errors.Is(err, errWrongRound), "stale document was not rejected for its round")
			printJSON(map[string]string{"rejected": "wrong-round"})
		} else if action == "negative-signature" {
			failIf(!errors.Is(err, errBadSignature), "invalid signature was not rejected")
			printJSON(map[string]string{"rejected": "bad-signature"})
		} else {
			check(err)
			printJSON(result)
		}
	case "retrieve", "negative-name", "negative-pin", "negative-path", "negative-route", "probe":
		path, host := fmt.Sprintf("/document/%d", stage), cfg.Peer
		if cfg.TLS.ServerName != "" { host = cfg.TLS.ServerName }
		switch action {
		case "negative-name":
			host = "not-a-fixture-role.invalid"
		case "negative-pin":
			cfg.TLS.LeafSHA = strings.Repeat("0", 64)
		case "negative-path":
			path = "/intentional-miss"
		case "probe":
			path = "/ready"
		}
		raw, receipt, err := fetch(cfg.Peer, stage, path, cfg.TLS, host)
		if action == "negative-pin" {
			failIf(!errors.Is(err, errWrongPin), "wrong pin did not fail certificate check")
			printJSON(map[string]string{"rejected": "leaf-pin"})
			return
		}
		if action == "negative-name" {
			var nameError x509.HostnameError
			failIf(!errors.As(err, &nameError), "wrong DNS name did not fail certificate check")
			printJSON(map[string]string{"rejected": "hostname-verification"})
			return
		}
		check(err)
		switch action {
		case "negative-path", "negative-route":
			failIf(receipt.Status != 404, "unexpected path was routed")
			printJSON(receipt)
		case "probe":
			failIf(receipt.Status != 200 || !bytes.Equal(raw, encode(map[string]any{"role": cfg.Peer, "stage": stage})),
				"unexpected service identity")
			printJSON(receipt)
		default:
			failIf(receipt.Status != 200, "delivery failed")
			cfg.Signature, receipt.Signature = receipt.Signature, nil
			result, err := receive(raw, cfg, receipt)
			check(err)
			printJSON(result)
		}
	}
}

func run(args []string) {
	failIf(len(args) < 1 || len(args) > 2, "action and optional round required")
	action := args[0]
	stage := 0
	if len(args) == 2 {
		value, err := strconv.Atoi(args[1])
		check(err)
		failIf(value != 1 && value != 2, "invalid round")
		stage = value
	}
	switch action {
	case "idle":
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		<-sig
	case "certs":
		var profiles []profile
		stdin(&profiles)
		printJSON(certificates(profiles))
	case "signer":
		public, key, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		pass := filepath.Join(stateDir, "sender.key")
		file, err := os.OpenFile(pass, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		check(err)
		_, err = file.Write(key)
		check(err)
		check(file.Close())
		printJSON(map[string]any{"public": public})
	case "measure":
		elf := read(indexPath)
		failIf(!bytes.HasPrefix(elf, []byte{0x7f, 'E', 'L', 'F'}), "not a Linux ELF")
		printJSON(map[string]any{"elfSHA256": sha(elf), "elfBytes": len(elf), "rolePID": os.Getpid()})
	case "negative-binary":
		out, err := invokeIndex([]byte("{broken"))
		var failed *exec.ExitError
		failIf(!errors.As(err, &failed) || len(out) > 0, "invalid JSON reached program output")
		printJSON(map[string]any{"rejected": "malformed-json", "exit": failed.ExitCode()})
	default:
		failIf(stage == 0, "a round is required")
		dir := stageDir(stage)
		switch action {
		case "send":
			raw, err := limited(os.Stdin)
			check(err)
			check(os.Mkdir(dir, 0700))
			write(filepath.Join(dir, "document.json"), raw)
			key := read(filepath.Join(stateDir, "sender.key"))
			signature := ed25519.Sign(key, raw)
			write(filepath.Join(dir, "signature"), signature)
			printJSON(map[string]any{"sha256": sha(raw), "signature": signature})
		case "emit":
			_, err := os.Stdout.Write(read(filepath.Join(dir, "document.json")))
			check(err)
		case "configure":
			var cfg caseConfig
			stdin(&cfg)
			failIf(cfg.Stage != stage || !knownPeer(cfg.Role), "invalid service config")
			check(os.MkdirAll(dir, 0700))
			write(filepath.Join(dir, "service.json"), encode(cfg))
			printJSON(map[string]int{"configured": stage})
		case "serve":
			serve(stage)
		case "close":
			closeListener(stage)
		case "upstream":
			_, err := os.Stdout.Write(read(filepath.Join(dir, "upstream.json")))
			check(err)
		case "file", "negative-stage", "negative-signature", "retrieve", "negative-name", "negative-pin", "negative-path", "negative-route", "probe":
			intake(action, stage)
		default:
			failIf(true, "unknown fixture action")
		}
	}
}

func main() {
	defer func() {
		if problem := recover(); problem != nil {
			fmt.Fprintln(os.Stderr, problem)
			os.Exit(1)
		}
	}()
	run(os.Args[1:])
}
