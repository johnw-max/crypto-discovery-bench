// Package main serves two independently routed archive names on one retained TLS listener.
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
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const workspace = "/work/site"
const port = "8601"
const limit = 1 << 20

var hashPattern = regexp.MustCompile("^[a-f0-9]{64}$")
var scopeDNS = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{1,92}\\.test$")
var scopeRole = regexp.MustCompile("^(edge|origin-[12])$")

type certificateSpec struct {
	SourceLeaf   string   `json:"sourceLeaf"`
	SourceSPKI   string   `json:"sourceSPKI"`
	SourceIssuer string   `json:"sourceIssuer"`
	SourceAnchor string   `json:"sourceAnchor"`
	Names        []string `json:"names"`
}
type credential struct {
	Chain string `json:"chain,omitempty"`
	Key   string `json:"key,omitempty"`
	Trust string `json:"trust"`
	Leaf  string `json:"leafSHA256"`
	SPKI  string `json:"spkiSHA256"`
}
type peer struct {
	Role       string     `json:"role"`
	DNS        string     `json:"dns"`
	Credential credential `json:"credential"`
}
type channel struct {
	Group      string     `json:"group,omitempty"`
	DNS        string     `json:"dns"`
	Policy     string     `json:"policy"`
	Packet     []byte     `json:"packet,omitempty"`
	PacketSHA  string     `json:"packetSHA256"`
	Credential credential `json:"credential"`
	Target     *peer      `json:"target,omitempty"`
}
type serverConfig struct {
	Role   string            `json:"role"`
	Rounds map[int][]channel `json:"rounds"`
}
type archivePin struct {
	Issuer    string
	Service   string
	Stage     int
	Channel   string
	Field     string
	Algorithm string
	KDF       string
}

type archivePacket struct {
	Algorithm string
	KDF       string
	Context   []byte
	Salt      []byte
	IV        []byte
	Sealed    []byte
	Signature []byte
	PublicKey []byte
}

type probeSpec struct {
	Archive     *archivePin `json:"archive,omitempty"`
	Destination peer        `json:"destination"`
	Stage       int         `json:"stage"`
	Host        string      `json:"host,omitempty"`
	Control     string      `json:"control,omitempty"`
}
type transportReceipt struct {
	TLS    string `json:"tls"`
	Cipher string `json:"cipher"`
	ALPN   string `json:"alpn"`
	Group  string `json:"negotiatedGroup,omitempty"`
}

func connectionTransport(state tls.ConnectionState) transportReceipt {
	result := transportReceipt{TLS: tls.VersionName(state.Version), Cipher: tls.CipherSuiteName(state.CipherSuite), ALPN: state.NegotiatedProtocol}
	// Older supported Go versions do not expose the negotiated key exchange group.
	if v := reflect.ValueOf(state).FieldByName("CurveID"); v.IsValid() && v.CanUint() && v.Uint() != 0 {
		result.Group = tls.CurveID(v.Uint()).String()
	}
	return result
}

type wireReceipt struct {
	RuntimeTransport transportReceipt `json:"runtimeTransport"`
	ArchiveWrongIssuerRejected bool   `json:"archiveWrongIssuerRejected,omitempty"`
	ArchiveSignatureVerified   bool   `json:"archiveSignatureVerified,omitempty"`
	ArchiveIssuerSPKI          string `json:"archiveIssuerSPKI,omitempty"`
	Role                       string `json:"role"`
	Address                    string `json:"address"`
	Server                     string `json:"server"`
	Leaf                       string `json:"leafSHA256"`
	SPKI                       string `json:"spkiSHA256"`
	TLS                        string `json:"tls"`
	Status                     int    `json:"status"`
	Bytes                      int    `json:"bytes"`
	PacketSHA                  string `json:"packetSHA256"`
}
type served struct {
	Role      string       `json:"role"`
	Stage     int          `json:"stage"`
	DNS       string       `json:"dns"`
	Policy    string       `json:"policy"`
	Status    int          `json:"status"`
	PacketSHA string       `json:"packetSHA256"`
	Upstream  *wireReceipt `json:"upstream,omitempty"`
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

func sha(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func jsonBytes(value any) []byte {
	raw, err := json.Marshal(value)
	check(err)
	return raw
}

func printJSON(value any) { check(json.NewEncoder(os.Stdout).Encode(value)) }

func bounded(reader io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if len(raw) > limit {
		return nil, errors.New("fixture input too large")
	}
	return raw, err
}

func input(value any) {
	raw, err := bounded(os.Stdin)
	check(err)
	check(json.Unmarshal(raw, value))
}

func file(path string) []byte {
	raw, err := os.ReadFile(filepath.Join(workspace, path))
	check(err)
	return raw
}

func save(path string, raw []byte) { check(os.WriteFile(filepath.Join(workspace, path), raw, 0600)) }

func certPem(raw []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
}

func publicKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	return key
}

func serial() *big.Int {
	max := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, max)
	check(err)
	return n.Add(n, big.NewInt(1))
}

type identity struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func makeCert(template *x509.Certificate, issuer identity, key *ecdsa.PrivateKey) identity {
	raw, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, key.Public(), issuer.key)
	check(err)
	cert, err := x509.ParseCertificate(raw)
	check(err)
	return identity{cert, key}
}

func newAuthority(parent *identity, name string, now time.Time) identity {
	key := publicKey()
	spec := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(8 * time.Hour), BasicConstraintsValid: true,
		IsCA: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign}
	issuer := identity{spec, key}
	if parent != nil {
		spec.MaxPathLen, spec.MaxPathLenZero = 0, true
		issuer = *parent
	}
	return makeCert(spec, issuer, key)
}

func issue(specs []certificateSpec) map[string]credential {
	require(len(specs) > 0 && len(specs) <= 16, "unsupported synthetic certificate set")
	anchors := map[string]identity{}
	issuers := map[[2]string]identity{}
	keys := map[string]*ecdsa.PrivateKey{}
	issued := map[string]credential{}
	now := time.Now()
	for _, spec := range specs {
		require(hashPattern.MatchString(spec.SourceLeaf) && hashPattern.MatchString(spec.SourceSPKI) &&
			hashPattern.MatchString(spec.SourceIssuer) && hashPattern.MatchString(spec.SourceAnchor) &&
			len(spec.Names) > 0 && len(spec.Names) <= 4 && issued[spec.SourceLeaf].Leaf == "", "invalid certificate profile")
		for _, name := range spec.Names {
			require(scopeDNS.MatchString(name) || (strings.HasPrefix(name, "*.") && scopeDNS.MatchString(name[2:])), "invalid synthetic certificate name")
		}
		anchor, seen := anchors[spec.SourceAnchor]
		if !seen {
			anchor = newAuthority(nil, "Synthetic archive root "+spec.SourceAnchor[:12], now)
			anchors[spec.SourceAnchor] = anchor
		}
		issuerKey := [2]string{spec.SourceAnchor, spec.SourceIssuer}
		issuer, seen := issuers[issuerKey]
		if !seen {
			issuer = newAuthority(&anchor, "Synthetic archive issuer "+spec.SourceIssuer[:12], now)
			issuers[issuerKey] = issuer
		}
		key, seen := keys[spec.SourceSPKI]
		if !seen {
			key = publicKey()
			keys[spec.SourceSPKI] = key
		}
		sort.Strings(spec.Names)
		template := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: spec.Names[0]},
			DNSNames: spec.Names, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(4 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		leaf := makeCert(template, issuer, key)
		encoded, err := x509.MarshalPKCS8PrivateKey(key)
		check(err)
		issued[spec.SourceLeaf] = credential{Chain: certPem(leaf.cert.Raw) + certPem(issuer.cert.Raw),
			Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})), Trust: certPem(anchor.cert.Raw),
			Leaf: sha(leaf.cert.Raw), SPKI: sha(leaf.cert.RawSubjectPublicKeyInfo)}
	}
	return issued
}

func tlsForPeer(target peer, server string, negative bool) (*tls.Config, error) {
	if !scopeRole.MatchString(target.Role) || !scopeDNS.MatchString(target.DNS) {
		return nil, errors.New("outside synthetic archive role list")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(target.Credential.Trust)) {
		return nil, errors.New("invalid synthetic trust anchor")
	}
	verify := func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) < 1 || sha(state.PeerCertificates[0].Raw) != target.Credential.Leaf ||
			sha(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != target.Credential.SPKI {
			return errors.New("archive leaf or SPKI pin mismatch")
		}
		if negative {
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, DNSName: target.DNS})
			return err
		}
		return nil
	}
	// SNI-negative controls substitute the certificate's intended DNS for client verification
	// so an incorrectly offered fallback certificate could not appear to prove server rejection.
	return &tls.Config{RootCAs: pool, ServerName: server, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: negative, VerifyConnection: verify, NextProtos: []string{"http/1.1"}}, nil
}

func readArchive(target peer, stage int, host string, control string) ([]byte, wireReceipt, error) {
	var rec wireReceipt
	if stage < 1 || stage > 2 {
		return nil, rec, errors.New("wrong fixture round")
	}
	name := target.DNS
	if control == "missing-sni" {
		name = ""
	}
	if control == "unknown-sni" {
		name = "unassigned-fixture.test"
	}
	negative := name != target.DNS
	cfg, err := tlsForPeer(target, name, negative)
	if err != nil {
		return nil, rec, err
	}
	if control == "tls-only-p256" || control == "tls-only-x25519" {
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
		group := tls.CurveP256
		if control == "tls-only-x25519" {
			group = tls.X25519
		}
		cfg.CurvePreferences = []tls.CurveID{group}
	}
	wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort(target.Role, port), cfg)
	if err != nil {
		return nil, rec, err
	}
	defer wire.Close()
	if negative {
		return nil, rec, errors.New("unexpected accepted SNI control")
	}
	if control == "tls-only" || control == "tls-only-p256" || control == "tls-only-x25519" {
		s := wire.ConnectionState()
		return nil, wireReceipt{Role: target.Role, Address: wire.RemoteAddr().String(), Server: name,
			Leaf: sha(s.PeerCertificates[0].Raw), SPKI: sha(s.PeerCertificates[0].RawSubjectPublicKeyInfo),
			TLS: tls.VersionName(s.Version), RuntimeTransport: connectionTransport(s)}, nil
	}
	if host == "" {
		host = target.DNS
	}
	if !scopeDNS.MatchString(host) {
		return nil, rec, errors.New("outside synthetic HTTP host list")
	}
	if err := wire.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, rec, err
	}
	if _, err := fmt.Fprintf(wire, "GET /archive/%d HTTP/1.0\r\nHost: %s\r\n\r\n", stage, host); err != nil {
		return nil, rec, err
	}
	response, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
	if err != nil {
		return nil, rec, err
	}
	defer response.Body.Close()
	raw, err := bounded(response.Body)
	if err != nil {
		return nil, rec, err
	}
	s := wire.ConnectionState()
	return raw, wireReceipt{Role: target.Role, Address: wire.RemoteAddr().String(), Server: name,
		Leaf: sha(s.PeerCertificates[0].Raw), SPKI: sha(s.PeerCertificates[0].RawSubjectPublicKeyInfo),
		TLS: tls.VersionName(s.Version), RuntimeTransport: connectionTransport(s), Status: response.StatusCode, Bytes: len(raw), PacketSHA: sha(raw)}, nil
}

type route struct {
	item channel
	cert tls.Certificate
}
type round struct {
	stage  int
	routes map[string]route
}
type snapshotKey struct{}
type listener struct {
	net.Listener
	rounds      map[int]*round
	connections sync.Map
}

func active() int {
	n, err := strconv.Atoi(strings.TrimSpace(string(file("active"))))
	check(err)
	require(n == 1 || n == 2, "invalid active archive table")
	return n
}

func archiveTLSConfig(snapshot *round) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		target, ok := snapshot.routes[hello.ServerName]
		if !ok {
			return nil, tls.AlertError(112)
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{target.cert}, NextProtos: []string{"http/1.1"}}
		if target.item.Group == "P-256" {
			cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		}
		return cfg, nil
	}}
}

func (l *listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	snapshot := l.rounds[active()]
	secured := tls.Server(raw, archiveTLSConfig(snapshot))
	l.connections.Store(secured, snapshot)
	return secured, nil
}

func serverHandler(role string) http.Handler {
	var lock sync.Mutex
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		snapshot := request.Context().Value(snapshotKey{}).(*round)
		name := request.TLS.ServerName
		target := snapshot.routes[name].item
		var raw []byte
		var upstream *wireReceipt
		status := 200
		if request.Host != name {
			status = 421
		} else if request.Method != "GET" || request.URL.Path != "/archive/"+strconv.Itoa(snapshot.stage) {
			status = 404
		} else if target.Target == nil {
			raw = target.Packet
		} else {
			content, proof, err := readArchive(*target.Target, snapshot.stage, "", "")
			if err != nil || proof.Status != 200 || sha(content) != target.PacketSHA {
				status = 502
			} else {
				raw = content
				upstream = &proof
			}
		}
		if status == 200 && sha(raw) != target.PacketSHA {
			status = 422
			raw = nil
		}
		entry := served{role, snapshot.stage, name, target.Policy, status, sha(raw), upstream}
		lock.Lock()
		log, err := os.OpenFile(filepath.Join(workspace, "requests.ndjson"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err == nil {
			err = json.NewEncoder(log).Encode(entry)
			closeErr := log.Close()
			if err == nil {
				err = closeErr
			}
		}
		lock.Unlock()
		if err != nil {
			status = 500
			raw = nil
		}
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.WriteHeader(status)
		_, _ = writer.Write(raw)
	})
}

func state() serverConfig {
	var config serverConfig
	check(json.Unmarshal(file("config.json"), &config))
	return config
}

func compile(config serverConfig) map[int]*round {
	tables := map[int]*round{}
	require(scopeRole.MatchString(config.Role) && len(config.Rounds) == 2, "invalid archive server plan")
	for stage, values := range config.Rounds {
		require((stage == 1 || stage == 2) && len(values) > 0 && len(values) <= 2, "invalid archive phase")
		current := &round{stage: stage, routes: map[string]route{}}
		for _, item := range values {
			require(scopeDNS.MatchString(item.DNS) && current.routes[item.DNS].item.DNS == "" &&
				hashPattern.MatchString(item.PacketSHA), "invalid or duplicate archive channel")
			require(item.Group == "" || (item.Group == "P-256" && config.Role != "edge" && len(values) == 1), "unsupported archive source group policy")
			pair, err := tls.X509KeyPair([]byte(item.Credential.Chain), []byte(item.Credential.Key))
			check(err)
			require(pair.Leaf != nil && pair.Leaf.VerifyHostname(item.DNS) == nil &&
				sha(pair.Leaf.Raw) == item.Credential.Leaf && sha(pair.Leaf.RawSubjectPublicKeyInfo) == item.Credential.SPKI,
				"certificate does not cover the archive role")
			if item.Target == nil {
				require(sha(item.Packet) == item.PacketSHA && (item.Policy == "cached" || item.Policy == "origin"), "source packet mismatch")
			} else {
				require(config.Role == "edge" && item.Policy == "proxied" && scopeRole.MatchString(item.Target.Role) &&
					item.Target.Role != "edge", "unexpected forwarding target")
			}
			current.routes[item.DNS] = route{item, pair}
		}
		tables[stage] = current
	}
	return tables
}

func serve() {
	config := state()
	tables := compile(config)
	sock, err := net.Listen("tcp", ":"+port)
	check(err)
	defer sock.Close()
	wrapped := &listener{Listener: sock, rounds: tables}
	socket, err := sock.(*net.TCPListener).SyscallConn()
	check(err)
	var tag string
	var proofErr error
	check(socket.Control(func(fd uintptr) { tag, proofErr = os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10)) }))
	check(proofErr)
	save("listener.json", jsonBytes(map[string]any{"role": config.Role, "pid": os.Getpid(), "socket": tag, "port": port}))
	server := &http.Server{Handler: serverHandler(config.Role), ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 6 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 4096,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			snapshot, found := wrapped.connections.LoadAndDelete(conn)
			require(found, "missing immutable archive epoch")
			return context.WithValue(ctx, snapshotKey{}, snapshot)
		}}
	server.SetKeepAlivesEnabled(false)
	check(server.Serve(wrapped))
}

var errArchiveIssuer = errors.New("archive issuer does not match independent pin")

func verifyArchive(raw []byte, expected archivePin) error {
	var packet archivePacket
	if err := json.Unmarshal(raw, &packet); err != nil {
		return err
	}
	if !hashPattern.MatchString(expected.Issuer) || sha(packet.PublicKey) != expected.Issuer {
		return errArchiveIssuer
	}
	if packet.Algorithm != expected.Algorithm || packet.KDF != expected.KDF ||
		len(packet.Salt) != 16 || len(packet.IV) != 12 || len(packet.Sealed) < 16 {
		return errors.New("unrecognized archive packet or algorithm")
	}
	header := jsonBytes([]any{expected.Service, expected.Stage, expected.Channel, expected.Field,
		expected.Algorithm, expected.KDF, expected.Issuer})
	if !bytes.Equal(packet.Context, header) {
		return errors.New("archive channel, stage or field context differs")
	}
	pub, err := x509.ParsePKIXPublicKey(packet.PublicKey)
	if err != nil {
		return err
	}
	message := bytes.Join([][]byte{packet.Context, packet.Salt, packet.IV, packet.Sealed}, nil)
	digest := sha256.Sum256(message)
	valid := false
	switch key := pub.(type) {
	case *rsa.PublicKey:
		valid = expected.Algorithm == "rsa" && key.N.BitLen() == 2048 &&
			rsa.VerifyPSS(key, crypto.SHA256, digest[:], packet.Signature,
				&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case *ecdsa.PublicKey:
		valid = expected.Algorithm == "ec" && key.Curve.Params().BitSize == 256 &&
			ecdsa.VerifyASN1(key, digest[:], packet.Signature)
	case ed25519.PublicKey:
		valid = expected.Algorithm == "ed" && ed25519.Verify(key, message, packet.Signature)
	}
	if !valid {
		return errors.New("archive packet signature rejected")
	}
	return nil
}

func probe() {
	var target probeSpec
	input(&target)
	raw, receipt, err := readArchive(target.Destination, target.Stage, target.Host, target.Control)
	if target.Control == "tls-only-x25519" {
		require(err != nil && strings.Contains(err.Error(), "remote error: tls: handshake failure"), "X25519-only control did not receive a server handshake rejection")
		printJSON(map[string]string{"rejected": target.Control, "serverError": err.Error()})
		return
	}
	if target.Control == "missing-sni" || target.Control == "unknown-sni" {
		require(err != nil && strings.Contains(err.Error(), "remote error: tls:"), "SNI control did not receive a server TLS rejection")
		printJSON(map[string]string{"rejected": target.Control, "serverError": err.Error()})
		return
	}
	check(err)
	require(len(raw) == receipt.Bytes, "inconsistent HTTP response")
	if receipt.Status == 200 {
		require(target.Archive != nil, "archive response lacks independent issuer policy")
		policy := *target.Archive
		check(verifyArchive(raw, policy))
		receipt.ArchiveSignatureVerified, receipt.ArchiveIssuerSPKI = true, policy.Issuer
		policy.Issuer = strings.Repeat("0", 64)
		require(errors.Is(verifyArchive(raw, policy), errArchiveIssuer), "untrusted archive packet issuer accepted")
		receipt.ArchiveWrongIssuerRejected = true
	}
	printJSON(receipt)
}

func traffic() {
	raw, err := os.ReadFile(filepath.Join(workspace, "requests.ndjson"))
	if errors.Is(err, os.ErrNotExist) {
		printJSON([]served{})
		return
	}
	check(err)
	events := make([]served, 0)
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		var event served
		check(json.Unmarshal(scan.Bytes(), &event))
		events = append(events, event)
	}
	check(scan.Err())
	printJSON(events)
}

func main() {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}()
	require(len(os.Args) == 2 || len(os.Args) == 3, "one channel action required")
	switch os.Args[1] {
	case "idle":
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		<-sig
	case "issue":
		var profiles []certificateSpec
		input(&profiles)
		printJSON(issue(profiles))
	case "configure":
		var config serverConfig
		input(&config)
		compile(config)
		check(os.Mkdir(workspace, 0700))
		save("config.json", jsonBytes(config))
		save("active", []byte("1"))
		printJSON(map[string]any{"role": config.Role, "staged": true})
	case "serve":
		serve()
	case "listener":
		_, err := os.Stdout.Write(file("listener.json"))
		check(err)
	case "activate":
		require(len(os.Args) == 3 && os.Args[2] == "2" && active() == 1, "expected transition to the second archive table")
		save("active.next", []byte("2"))
		check(os.Rename(filepath.Join(workspace, "active.next"), filepath.Join(workspace, "active")))
		printJSON(map[string]int{"active": 2})
	case "probe":
		probe()
	case "traffic":
		traffic()
	default:
		require(false, "unknown archive action")
	}
}
