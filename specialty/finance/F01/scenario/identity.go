// Split-process local identities. Only public DER certificates cross the enrollment channel.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type Enrollment struct {
	Stage  int
	Pins   map[string][]byte
	Signer string
}
type Link struct {
	Stage                                     int
	Client, Server, Peer, Leaf, Method, Route string
	Status                                    int
	TLS                                       uint16
}

func slot(n int, suffix string) string { return fmt.Sprintf("/identity/%d.%s", n, suffix) }
func keypair(n int) tls.Certificate {
	b, err := os.ReadFile(slot(n, "der"))
	must(err)
	k, err := os.ReadFile(slot(n, "key"))
	must(err)
	cert, err := x509.ParseCertificate(b)
	must(err)
	return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: ed25519.PrivateKey(k), Leaf: cert}
}
func generate(role string, n int) {
	p, k, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	must(err)
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: role}, DNSNames: []string{role},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, p, k)
	must(err)
	for kind, content := range map[string][]byte{"der": der, "key": k} {
		f, e := os.OpenFile(slot(n, kind), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		must(e)
		_, e = f.Write(content)
		must(e)
		must(f.Close())
	}
	send(os.Stdout, struct {
		Role   string
		Stage  int
		DER    []byte
		SHA256 string
	}{role, n, der, hexDigest(der)})
}
func active() Enrollment {
	b, e := os.ReadFile("/identity/current")
	must(e)
	var cfg Enrollment
	must(json.Unmarshal(b, &cfg))
	return cfg
}
func bindRole(role string, n int) {
	var cfg Enrollment
	d := json.NewDecoder(io.LimitReader(os.Stdin, 16384))
	d.DisallowUnknownFields()
	must(d.Decode(&cfg))
	require(cfg.Stage == n && len(cfg.Pins) == 3)
	require((role == "archive" && len(cfg.Signer) == 64) || (role != "archive" && cfg.Signer == ""))
	if _, e := os.Stat("/identity/current"); e == nil {
		require(role != "reporter" && n == 2 && active().Stage == 1)
	} else {
		require(os.IsNotExist(e) && (n == 1 || role == "reporter"))
	}
	for _, r := range []string{"intake", "archive", "reporter"} {
		cert, e := x509.ParseCertificate(cfg.Pins[r])
		must(e)
		require(cert.Subject.CommonName == r && cert.VerifyHostname(r) == nil && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil)
	}
	require(bytes.Equal(keypair(n).Leaf.Raw, cfg.Pins[role]))
	f, e := os.OpenFile("/identity/current.tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(e)
	send(f, cfg)
	must(f.Close())
	must(os.Rename("/identity/current.tmp", "/identity/current"))
	send(os.Stdout, map[string]any{"role": role, "stage": n, "signer": cfg.Signer, "leaf": hexDigest(cfg.Pins[role])})
}
func identityCommand(role string) bool {
	switch os.Args[1] {
	case "issue":
		generate(role, parse(os.Args[2]))
	case "enroll":
		bindRole(role, parse(os.Args[2]))
	case "links":
		send(os.Stdout, links())
	default:
		return false
	}
	return true
}
func roots(pins map[string][]byte) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, value := range pins {
		cert, err := x509.ParseCertificate(value)
		must(err)
		pool.AddCert(cert)
	}
	return pool
}
func links() []Link {
	b, e := os.ReadFile("/identity/links")
	must(e)
	var entries []Link
	d := json.NewDecoder(bytes.NewReader(b))
	for {
		var l Link
		err := d.Decode(&l)
		if err == io.EOF {
			break
		}
		must(err)
		entries = append(entries, l)
	}
	return entries
}
func note(l Link) {
	f, e := os.OpenFile("/identity/links", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	must(e)
	send(f, l)
	must(f.Close())
}
func authenticated(role, permitted string, m *http.ServeMux) {
	config := &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := active()
		return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{keypair(cfg.Stage)},
			ClientCAs: roots(cfg.Pins), ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}, nil
	}}
	check := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := active()
		require(r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0)
		other := r.TLS.PeerCertificates[0]
		claimed := other.Subject.CommonName
		require(bytes.Equal(other.Raw, cfg.Pins[claimed]))
		w.Header().Set("X-Client-Leaf", hexDigest(other.Raw))
		if claimed != permitted {
			http.Error(w, "role not permitted", http.StatusForbidden)
			return
		}
		m.ServeHTTP(w, r)
	})
	server := &http.Server{Addr: ":8443", Handler: check, ReadHeaderTimeout: 3 * time.Second, TLSConfig: config}
	must(server.ListenAndServeTLS("", ""))
}
func connectionConfig(target, credential string) *tls.Config {
	cfg := active()
	current := cfg.Stage
	if credential == "previous" {
		current--
		require(current == 1)
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: target, RootCAs: roots(map[string][]byte{target: cfg.Pins[target]})}
	if credential != "none" {
		identity := keypair(current)
		conf.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &identity, nil }
	}
	return conf
}
func request(method, target, path string, n int) (*http.Response, error) {
	conf := connectionConfig(target, "current")
	endpoint := fmt.Sprintf("https://%s:8443/%s/%d", target, path, n)
	req, e := http.NewRequest(method, endpoint, nil)
	must(e)
	cl := http.Client{Transport: &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true}, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return cl.Do(req)
}
func deniedCredential(target string, credential string) string {
	// In TLS 1.3 the server may reject the client after the local handshake
	// returns. Read the alert, never write an application record on this path.
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", target+":8443", connectionConfig(target, credential))
	if e == nil {
		defer c.Close()
		must(c.SetReadDeadline(time.Now().Add(4 * time.Second)))
		var buf [1]byte
		var count int
		count, e = c.Read(buf[:])
		require(count == 0 && e != nil)
	}
	reason := e.Error()
	i := strings.Index(reason, "remote error: tls: ")
	require(i >= 0 && strings.Contains(reason[i:], "certificate"))
	return reason[i:]
}
func fetch(method, target, path string, n int, out any) int {
	cfg := active()
	client := keypair(cfg.Stage).Leaf.Subject.CommonName
	resp, e := request(method, target, path, n)
	must(e)
	defer resp.Body.Close()
	require(resp.TLS != nil && resp.TLS.Version == tls.VersionTLS13 && len(resp.TLS.VerifiedChains) > 0)
	require(bytes.Equal(resp.TLS.PeerCertificates[0].Raw, cfg.Pins[target]))
	fp := resp.Header.Get("X-Client-Leaf")
	require(fp == hexDigest(cfg.Pins[client]))
	note(Link{cfg.Stage, client, target, fp, hexDigest(resp.TLS.PeerCertificates[0].Raw), method, path + "/" + strconv.Itoa(n), resp.StatusCode, resp.TLS.Version})
	if resp.StatusCode == 200 && out != nil {
		must(json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(out))
	}
	return resp.StatusCode
}
