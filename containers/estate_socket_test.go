package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestOrdinarySocketPartition(t *testing.T) {
	a := endpoint{Alias: "first", DNS: "first.test", Port: 8501, SourceLeaf: fmt.Sprintf("%064x", 1), SourceEndpoint: &sourceEndpoint{"node-02", "first.test", 9443}}
	b := endpoint{Alias: "second", DNS: "second.test", Port: 8501, SourceLeaf: fmt.Sprintf("%064x", 2), SourceEndpoint: &sourceEndpoint{"node-02", "second.test", 9443}}
	c := b
	c.Port = 8502
	c.SourceEndpoint = &sourceEndpoint{"node-02", "second.test", 9444}
	groups := endpointSocketGroups("node-02", []endpoint{a, b, c})
	if len(groups) != 2 || len(groups[8501]) != 2 || len(groups[8502]) != 1 {
		t.Fatal("socket partition differs")
	}
	split := b
	split.Port = 8503
	expectPanic(t, func() { endpointSocketGroups("node-02", []endpoint{a, split}) })
	collapsed := c
	collapsed.Port = 8501
	expectPanic(t, func() { endpointSocketGroups("node-02", []endpoint{a, collapsed}) })
	duplicate := b
	duplicate.Alias = "different-alias"
	expectPanic(t, func() { endpointSocketGroups("node-02", []endpoint{b, duplicate}) })
	unbound := a
	unbound.SourceEndpoint = nil
	expectPanic(t, func() { endpointSocketGroups("node-02", []endpoint{unbound}) })
}

func socketTestCredentials(t *testing.T) (endpoint, endpoint, map[string]tls.Certificate, map[string]credential) {
	caKey, ca := fixtureAuthority(t)
	dir := t.TempDir()
	makeEndpoint := func(name string, p *sourceProfile) (endpoint, credential, tls.Certificate) {
		p.DNSNames = []string{name}
		p.Subject = name
		x := fixtureCert(t, p, keyPair(p.KeyAlgorithm, p.KeyBits), caKey, ca)
		x.DNS = name
		x.Alias = name + ":443"
		x.Port = 8501
		x.SourceEndpoint = &sourceEndpoint{"node-02", name, 9443}
		c := makeCredential(x, dir)
		cert, err := tls.X509KeyPair([]byte(c.Public), []byte(c.SyntheticPrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		return x, c, cert
	}
	p := sampleProfile("first", "key1", "issuer", "RSA", 2048, false)
	p.MinTLS = "TLSv1.2"
	p.MaxTLS = ptr("TLSv1.2")
	p.ObservedTLS = ptr("TLSv1.2")
	p.ObservedCipher = ptr("ECDHE-RSA-AES256-GCM-SHA384")
	p.ConfiguredGroup = ptr("P-256")
	a, ac, ap := makeEndpoint("first.test", p)
	p = sampleProfile("second", "key2", "issuer", "EC", 256, false)
	b, bc, bp := makeEndpoint("second.test", p)
	return a, b, map[string]tls.Certificate{a.DNS: ap, b.DNS: bp}, map[string]credential{a.DNS: ac, b.DNS: bc}
}

func TestSharedSocketActualTCP(t *testing.T) {
	a, b, pairs, creds := socketTestCredentials(t)
	manifest := digest([]byte("manifest"))
	group := endpointSocketGroups("node-02", []endpoint{a, b})[8501]
	srv := estateSocketServer(group, pairs, "node-02", 1, manifest)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer srv.Close()
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveEstateTLS([]*http.Server{srv}, []net.Listener{l}, stop) }()
	for _, e := range group {
		cfg := tlsProfile(e.Profile)
		cfg.ServerName = e.DNS
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AppendCertsFromPEM([]byte(creds[e.DNS].Authority))
		cfg.NextProtos = []string{"h2", "http/1.1"}
		for _, host := range []string{e.DNS, "wrong.test"} {
			wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			wire.SetDeadline(time.Now().Add(3 * time.Second))
			state := wire.ConnectionState()
			if len(state.PeerCertificates) != 1 || digest(state.PeerCertificates[0].Raw) != creds[e.DNS].Leaf || state.Version != version(*e.Profile.ObservedTLS) || state.NegotiatedProtocol != "http/1.1" || state.ServerName != e.DNS {
				t.Fatalf("wrong routed crypto: %+v", state)
			}
			if e.DNS == a.DNS && (state.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 || state.CurveID != tls.CurveP256) {
				t.Fatal("TLS12 exact route policy lost")
			}
			if _, err := fmt.Fprintf(wire, "GET /status HTTP/1.0\r\nHost: %s\r\n\r\n", host); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			wire.Close()
			if err != nil {
				t.Fatal(err)
			}
			if host == e.DNS {
				if resp.StatusCode != 200 || string(data) != string(encoded(report{"node-02", 1, e.Alias, manifest})) {
					t.Fatalf("wrong routed status %d %s", resp.StatusCode, data)
				}
				t.Logf("actual same TCP %s SNI=%s leaf=%s, %s, %s, %s HTTP200", l.Addr(), e.DNS, creds[e.DNS].Leaf, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), state.CurveID)
			} else if resp.StatusCode != 421 || len(data) != 0 {
				t.Fatalf("wrong Host accepted %d %s", resp.StatusCode, data)
			}
		}
	}
	if creds[a.DNS].Leaf == creds[b.DNS].Leaf {
		t.Fatal("distinct source leaf collapsed")
	}
	for _, sni := range []string{"", "unknown.test"} {
		c := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), c)
		if wire != nil {
			wire.Close()
		}
		if err == nil {
			t.Fatalf("unexpected default route %q", sni)
		}
		t.Logf("missing/unknown SNI %q rejected: %v", sni, err)
	}
	stop <- os.Interrupt
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSingleOrdinarySocketAcceptsNoSNI(t *testing.T) {
	a, _, pairs, creds := socketTestCredentials(t)
	srv := estateSocketServer([]endpoint{a}, map[string]tls.Certificate{a.DNS: pairs[a.DNS]}, "node-02", 1, "manifest")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer srv.Close()
	go srv.ServeTLS(l, "", "")
	c := tlsProfile(a.Profile)
	c.InsecureSkipVerify = true // negative check of legacy no-SNI path; verify actual leaf separately.
	wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	if digest(wire.ConnectionState().PeerCertificates[0].Raw) != creds[a.DNS].Leaf {
		t.Fatal("wrong single-route certificate")
	}
	wire.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(wire, "GET /status HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(raw) != string(encoded(report{"node-02", 1, a.Alias, "manifest"})) {
		t.Fatalf("single-route compatibility changed: %v %s %v", resp.StatusCode, raw, err)
	}
	t.Log("single native-style socket accepted generic no-SNI/status client with exact leaf")
}
