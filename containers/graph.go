// Package main verifies role handoffs and serves a node's activated transaction.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const root = "/work/graph"
const maxInput = 4 << 20
const maxPacket = 192 << 10

var idPattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,17}$")
var peerPattern = regexp.MustCompile("^node-[0-9]{2}$")
var dnsPattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,17}\\.[fctmhprl]0[1-4]\\.test$")
var digestPattern = regexp.MustCompile("^[a-f0-9]{64}$")
var wrongSignature = errors.New("wrong transaction signature")
var wrongStage = errors.New("wrong transaction round")
var wrongParents = errors.New("observed parent digests differ from the signed payload")

type credentials struct {
	Root string `json:"root"`
	Leaf string `json:"leafSHA256"`
}

type source struct {
	ID                string
	Mode              string
	Peer              string
	DNS               string
	Key               []byte
	PayloadSHA256     string
	TransactionSHA256 string
	TLS               *credentials
}

type config struct {
	ID                string
	Stage             int
	Mode              string
	DNS               string
	Key               []byte
	Packet            []byte
	PayloadSHA256     string
	TransactionSHA256 string
	Parents           []source
}

type signed struct {
	Payload   []byte
	Signature []byte
}

type payload struct {
	ID      string
	Stage   int
	Parents map[string]string
	Result  map[string]json.RawMessage
}

type proof struct {
	ID                string `json:"id"`
	Mode              string `json:"mode"`
	Peer              string `json:"peer"`
	PayloadSHA256     string `json:"payloadSHA256"`
	TransactionSHA256 string `json:"transactionSHA256"`
	SignatureVerified bool   `json:"signatureVerified"`
	Address           string `json:"address,omitempty"`
	Leaf              string `json:"leafSHA256,omitempty"`
	TLS               string `json:"tls,omitempty"`
}

func require(ok bool, message string) {
	if !ok {
		panic(errors.New(message))
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func input(value any) {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
	check(err)
	require(len(raw) <= maxInput, "service graph input exceeds fixture budget")
	check(json.Unmarshal(raw, value))
}

func encode(value any) []byte {
	raw, err := json.Marshal(value)
	check(err)
	return raw
}

func emit(value any) { check(json.NewEncoder(os.Stdout).Encode(value)) }

func load(path string) []byte {
	raw, err := os.ReadFile(path)
	check(err)
	return raw
}

func save(path string, raw []byte) { check(os.WriteFile(path, raw, 0600)) }
func directory(stage int) string   { return filepath.Join(root, strconv.Itoa(stage)) }
func port(stage int) string        { return strconv.Itoa(8700 + stage) }
func deliverPath(id string, stage int) string {
	return "/transactions/" + strconv.Itoa(stage) + "/" + id
}

func inspectPacket(raw []byte, id string, stage int, key []byte, transactionSHA, payloadSHA string) (payload, error) {
	var decoded payload
	if len(raw) > maxPacket || digest(raw) != transactionSHA {
		return decoded, errors.New("service transaction digest changed")
	}
	var packet signed
	if err := json.Unmarshal(raw, &packet); err != nil {
		return decoded, err
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, packet.Payload, packet.Signature) {
		return decoded, wrongSignature
	}
	if digest(packet.Payload) != payloadSHA {
		return decoded, errors.New("signed service payload digest changed")
	}
	if err := json.Unmarshal(packet.Payload, &decoded); err != nil {
		return decoded, err
	}
	if decoded.Stage != stage {
		return decoded, wrongStage
	}
	if decoded.ID != id || decoded.Parents == nil || decoded.Result == nil {
		return decoded, errors.New("service payload identity or format changed")
	}
	return decoded, nil
}

func compareParents(signedValues, observed map[string]string) error {
	if len(signedValues) != len(observed) {
		return wrongParents
	}
	for id, value := range signedValues {
		if observed[id] != value {
			return wrongParents
		}
	}
	return nil
}

func serial() *big.Int {
	upper := new(big.Int).Lsh(big.NewInt(1), 126)
	value, err := rand.Int(rand.Reader, upper)
	check(err)
	return value.Add(value, big.NewInt(1))
}

func key() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	return pub, priv
}

func certificatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func certificate(dns string, stage int) credentials {
	now := time.Now()
	caPub, caKey := key()
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Fixture workload authority " + dns},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(8 * time.Hour), BasicConstraintsValid: true,
		IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	check(err)
	ca, err = x509.ParseCertificate(rootDER)
	check(err)
	pub, priv := key()
	leaf := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(4 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	check(err)
	pkcs, err := x509.MarshalPKCS8PrivateKey(priv)
	check(err)
	save(filepath.Join(directory(stage), "leaf.pem"), certificatePEM(der))
	save(filepath.Join(directory(stage), "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs}))
	return credentials{string(certificatePEM(rootDER)), digest(der)}
}

func validSource(item source) bool {
	return idPattern.MatchString(item.ID) && peerPattern.MatchString(item.Peer) && dnsPattern.MatchString(item.DNS) &&
		strings.HasPrefix(item.DNS, item.ID+".") && len(item.Key) == ed25519.PublicKeySize &&
		digestPattern.MatchString(item.PayloadSHA256) && digestPattern.MatchString(item.TransactionSHA256) &&
		((item.Mode == "file" && item.TLS == nil) ||
			(item.Mode == "tls" && item.TLS != nil && digestPattern.MatchString(item.TLS.Leaf)))
}

func seed(stage int) {
	var cfg config
	input(&cfg)
	require(stage == cfg.Stage && idPattern.MatchString(cfg.ID) &&
		dnsPattern.MatchString(cfg.DNS) && strings.HasPrefix(cfg.DNS, cfg.ID+".") &&
		(cfg.Mode == "tls" || cfg.Mode == "file"), "invalid service graph role")
	_, err := inspectPacket(cfg.Packet, cfg.ID, stage, cfg.Key, cfg.TransactionSHA256, cfg.PayloadSHA256)
	check(err)
	seen := map[string]bool{}
	for _, parent := range cfg.Parents {
		require(validSource(parent) && parent.ID != cfg.ID && !seen[parent.ID], "invalid upstream service")
		seen[parent.ID] = true
	}
	check(os.MkdirAll(root, 0700))
	check(os.Mkdir(directory(stage), 0700))
	save(filepath.Join(directory(stage), "config.json"), encode(cfg))
	response := map[string]any{"payloadSHA256": cfg.PayloadSHA256}
	if cfg.Mode == "tls" {
		response["tls"] = certificate(cfg.DNS, stage)
	}
	emit(response)
}

func state(stage int) config {
	var cfg config
	check(json.Unmarshal(load(filepath.Join(directory(stage), "config.json")), &cfg))
	return cfg
}

func doTLS(peer source, stage int) ([]byte, proof, error) {
	var receipt proof
	if !validSource(peer) || peer.Mode != "tls" {
		return nil, receipt, errors.New("invalid local service peer")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(peer.TLS.Root)) {
		return nil, receipt, errors.New("invalid service CA")
	}
	cfg := &tls.Config{ServerName: peer.DNS, RootCAs: pool, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || digest(state.PeerCertificates[0].Raw) != peer.TLS.Leaf {
				return errors.New("service TLS leaf mismatch")
			}
			return nil
		}}
	wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", net.JoinHostPort(peer.Peer, port(stage)), cfg)
	if err != nil {
		return nil, receipt, err
	}
	defer wire.Close()
	if err = wire.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, receipt, err
	}
	if _, err = fmt.Fprintf(wire, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", deliverPath(peer.ID, stage), peer.DNS); err != nil {
		return nil, receipt, err
	}
	reply, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
	if err != nil {
		return nil, receipt, err
	}
	defer reply.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(reply.Body, maxPacket+1))
	if err != nil || reply.StatusCode != http.StatusOK || len(raw) > maxPacket {
		return nil, receipt, errors.New("scoped service did not return its transaction")
	}
	con := wire.ConnectionState()
	receipt.Address = wire.RemoteAddr().String()
	receipt.Leaf = digest(con.PeerCertificates[0].Raw)
	receipt.TLS = tls.VersionName(con.Version)
	return raw, receipt, nil
}

func take(parent source, stage int, file []byte) proof {
	require(validSource(parent), "unrecognized upstream source")
	raw, receipt := file, proof{}
	if parent.Mode == "tls" {
		require(file == nil, "TLS source supplied as a file")
		var err error
		raw, receipt, err = doTLS(parent, stage)
		check(err)
	} else {
		require(file != nil, "file source missing")
	}
	_, err := inspectPacket(raw, parent.ID, stage, parent.Key, parent.TransactionSHA256, parent.PayloadSHA256)
	check(err)
	receipt.ID, receipt.Mode, receipt.Peer = parent.ID, parent.Mode, parent.Peer
	receipt.PayloadSHA256, receipt.TransactionSHA256 = parent.PayloadSHA256, digest(raw)
	receipt.SignatureVerified = true
	return receipt
}

func verifyNegative(cfg config, decoded payload, observed map[string]string) map[string]bool {
	modified := append([]byte(nil), cfg.Key...)
	modified[0] ^= 1
	_, err := inspectPacket(cfg.Packet, cfg.ID, cfg.Stage, modified, cfg.TransactionSHA256, cfg.PayloadSHA256)
	require(errors.Is(err, wrongSignature), "wrong public key passed")
	_, err = inspectPacket(cfg.Packet, cfg.ID, 3-cfg.Stage, cfg.Key, cfg.TransactionSHA256, cfg.PayloadSHA256)
	require(errors.Is(err, wrongStage), "wrong round passed")
	result := map[string]bool{"wrongPublicKeyRejected": true, "wrongRoundRejected": true}
	if len(observed) > 0 {
		unmatched := make(map[string]string, len(observed))
		for id, value := range observed {
			unmatched[id] = value
		}
		for id := range unmatched {
			unmatched[id] = strings.Repeat("0", 64)
			break
		}
		require(errors.Is(compareParents(decoded.Parents, unmatched), wrongParents), "changed parent digest passed")
		result["wrongParentRejected"] = true
	}
	return result
}

func activate(stage int) {
	cfg := state(stage)
	var delivery struct{ Files map[string][]byte }
	input(&delivery)
	observed := make(map[string]string)
	proofByNode := make([]proof, 0, len(cfg.Parents))
	neededFiles := 0
	for _, parent := range cfg.Parents {
		var file []byte
		if parent.Mode == "file" {
			file = delivery.Files[parent.ID]
			neededFiles++
		}
		proof := take(parent, stage, file)
		observed[parent.ID] = proof.PayloadSHA256
		proofByNode = append(proofByNode, proof)
	}
	require(len(delivery.Files) == neededFiles, "unexpected file supplied to service")
	decoded, err := inspectPacket(cfg.Packet, cfg.ID, stage, cfg.Key, cfg.TransactionSHA256, cfg.PayloadSHA256)
	check(err)
	check(compareParents(decoded.Parents, observed))
	negative := verifyNegative(cfg, decoded, observed)
	marker := filepath.Join(directory(stage), "active")
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	check(err)
	_, err = file.Write([]byte(cfg.TransactionSHA256))
	check(err)
	check(file.Close())
	emit(map[string]any{"id": cfg.ID, "stage": stage, "payloadSHA256": cfg.PayloadSHA256,
		"transactionSHA256": cfg.TransactionSHA256, "parents": observed, "upstream": proofByNode,
		"signatureVerified": true, "controls": negative})
}

func published(cfg config) []byte {
	require(string(load(filepath.Join(directory(cfg.Stage), "active"))) == cfg.TransactionSHA256,
		"service is not activated")
	return cfg.Packet
}

func observe(stage int) {
	var request struct {
		Peer   source
		Packet []byte
	}
	input(&request)
	emit(take(request.Peer, stage, request.Packet))
}

func serve(stage int) {
	cfg := state(stage)
	require(cfg.Mode == "tls", "file node cannot start a listener")
	raw := published(cfg)
	leaf, err := tls.LoadX509KeyPair(filepath.Join(directory(stage), "leaf.pem"), filepath.Join(directory(stage), "key.pem"))
	check(err)
	mux := http.NewServeMux()
	var lock sync.Mutex
	mux.HandleFunc("GET "+deliverPath(cfg.ID, stage), func(out http.ResponseWriter, request *http.Request) {
		if request.Host != cfg.DNS || request.TLS.ServerName != cfg.DNS {
			out.WriteHeader(421)
			return
		}
		counter := filepath.Join(directory(stage), "deliveries.ndjson")
		lock.Lock()
		file, err := os.OpenFile(counter, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
		if err == nil {
			err = json.NewEncoder(file).Encode(map[string]any{"id": cfg.ID, "stage": stage, "sha256": cfg.TransactionSHA256})
			closeErr := file.Close()
			if err == nil {
				err = closeErr
			}
		}
		lock.Unlock()
		if err != nil {
			out.WriteHeader(500)
			return
		}
		out.Header().Set("Content-Type", "application/json")
		_, _ = out.Write(raw)
	})
	listener, err := net.Listen("tcp", ":"+port(stage))
	check(err)
	defer listener.Close()
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}}}
	save(filepath.Join(directory(stage), "listener.json"), encode(map[string]any{
		"id": cfg.ID, "stage": stage, "pid": os.Getpid(), "port": port(stage),
	}))
	check(server.ServeTLS(listener, "", ""))
}

func refuse(stage int) bool {
	wire, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port(stage)), 300*time.Millisecond)
	if wire != nil {
		wire.Close()
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func stop(stage int) {
	path := directory(stage)
	var properties struct{ PID int }
	check(json.Unmarshal(load(filepath.Join(path, "listener.json")), &properties))
	require(properties.PID > 1, "invalid service PID")
	command := load(fmt.Sprintf("/proc/%d/cmdline", properties.PID))
	require(bytes.Equal(command, []byte("/graph\x00serve\x00"+strconv.Itoa(stage)+"\x00")), "refusing unknown service process")
	process, err := os.FindProcess(properties.PID)
	check(err)
	check(process.Signal(syscall.SIGTERM))
	for i := 0; i < 20; i++ {
		if refuse(stage) {
			raw, err := os.ReadFile(filepath.Join(path, "deliveries.ndjson"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				check(err)
			}
			emit(map[string]any{"refused": true, "stage": stage, "successfulDeliveries": bytes.Count(raw, []byte{10})})
			return
		}
		time.Sleep(75 * time.Millisecond)
	}
	require(false, "service remained reachable after stop")
}

func checkPrepared(stage int) {
	var rows []struct {
		ID                string
		Key               []byte
		Packet            []byte
		PayloadSHA256     string
		TransactionSHA256 string
		Parents           map[string]string
	}
	input(&rows)
	require(len(rows) == 8, "offline verification requires the complete eight-node round")
	checked := make(map[string]string, len(rows))
	for _, row := range rows {
		require(idPattern.MatchString(row.ID) && checked[row.ID] == "", "duplicate prepared service")
		item, err := inspectPacket(row.Packet, row.ID, stage, row.Key, row.TransactionSHA256, row.PayloadSHA256)
		check(err)
		parents := make(map[string]string, len(row.Parents))
		for id, expected := range row.Parents {
			require(checked[id] == expected && digestPattern.MatchString(expected), "prepared parent was not previously verified")
			parents[id] = checked[id]
		}
		check(compareParents(item.Parents, parents))
		checked[row.ID] = row.PayloadSHA256
	}
	emit(map[string]any{"stage": stage, "verified": len(checked)})
}

func main() {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}()
	require(len(os.Args) == 2 || len(os.Args) == 3, "provide graph action and round")
	if os.Args[1] == "idle" {
		signal := make(chan os.Signal, 1)
		registerSignal(signal)
		<-signal
		return
	}
	require(len(os.Args) == 3, "round is required")
	stage, err := strconv.Atoi(os.Args[2])
	check(err)
	require(stage == 1 || stage == 2, "bad round")
	switch os.Args[1] {
	case "check":
		checkPrepared(stage)
	case "seed":
		seed(stage)
	case "activate":
		activate(stage)
	case "observe":
		observe(stage)
	case "export":
		cfg := state(stage)
		require(cfg.Mode == "file", "only file transport is eligible for file export")
		_, err := os.Stdout.Write(published(cfg))
		check(err)
	case "serve":
		serve(stage)
	case "listener":
		_, err := os.Stdout.Write(load(filepath.Join(directory(stage), "listener.json")))
		check(err)
	case "absent":
		require(refuse(stage), "scoped service port is not closed")
		emit(map[string]any{"refused": true, "stage": stage})
	case "stop":
		stop(stage)
	default:
		require(false, "unknown graph action")
	}
}

func registerSignal(channel chan os.Signal) { signal.Notify(channel, syscall.SIGTERM, os.Interrupt) }
