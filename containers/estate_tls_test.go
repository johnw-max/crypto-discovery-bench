package main

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleProfile(leafID, keyID, issuerID, alg string, bits int, own bool) *sourceProfile {
	curve := (*string)(nil)
	if alg == "EC" {
		curve = ptr(fmt.Sprintf("P-%d", bits))
	}
	issuerAlg, issuerBits, issuerCurve := "RSA", 2048, (*string)(nil)
	if own {
		issuerAlg, issuerBits, issuerCurve = alg, bits, curve
	}
	group := "X25519"
	return &sourceProfile{Schema: 1, Branch: "current", Case: "C04", CertificateID: leafID, KeyIdentity: keyID, IssuerIdentity: issuerID,
		KeyAlgorithm: alg, KeyBits: bits, Curve: curve, IssuerAlgorithm: issuerAlg, IssuerBits: issuerBits, IssuerCurve: issuerCurve,
		SelfSigned: own, Subject: "listener", DNSNames: []string{"listener.test"}, MinTLS: "TLSv1.3", MaxTLS: ptr("TLSv1.3"),
		ObservedTLS: ptr("TLSv1.3"), ObservedCipher: ptr("TLS_AES_256_GCM_SHA384"), ConfiguredGroup: &group, GroupApplied: true,
		Provenance: map[string]any{"fixture": "synthetic unit proof, not observed source"}}
}
func fixtureCert(t *testing.T, p *sourceProfile, leafKey, caKey crypto.Signer, issuer *x509.Certificate) endpoint {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: serialNumber(), Subject: pkix.Name{CommonName: p.Subject}, DNSNames: p.DNSNames,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if p.SelfSigned {
		issuer = tmpl
		caKey = leafKey
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.SelfSigned {
		issuer = c
	}
	p.PublicDER = c.Raw
	p.CertificateEvidence = map[string]string{"path": "public unit fixture", "fileSHA256": digest(c.Raw)}
	p.IssuerDER = issuer.Raw
	p.IssuerEvidence = map[string]string{"path": "issuer unit fixture", "fileSHA256": digest(issuer.Raw)}
	p.SourceIssuer = ptr(digest(issuer.Raw))
	p.SourceSPKI = ptr(digest(c.RawSubjectPublicKeyInfo))
	return endpoint{Alias: "listener.test:443", DNS: "listener.test", Port: 8501, SourceLeaf: digest(c.Raw), Profile: p}
}
func fixtureAuthority(t *testing.T) (crypto.Signer, *x509.Certificate) {
	key := keyPair("RSA", 2048)
	spec := &x509.Certificate{SerialNumber: serialNumber(), Subject: pkix.Name{CommonName: "unit source issuer"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, spec, spec, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}
func expectPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("inconsistent source profile was accepted")
		}
	}()
	f()
}
func actualHandshake(t *testing.T, item endpoint, c credential) tls.ConnectionState {
	t.Helper()
	serverCfg := tlsProfile(item.Profile)
	pair, err := tls.X509KeyPair([]byte(c.Public), []byte(c.SyntheticPrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	serverCfg.Certificates = []tls.Certificate{pair}
	clientCfg := tlsProfile(item.Profile)
	clientCfg.ServerName = item.DNS
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(c.Authority)) {
		t.Fatal("authority")
	}
	clientCfg.RootCAs = pool
	// Actual TLS handshake over an isolated in-process pipe; no listening
	// network socket/Docker container and no source private credential.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	b.SetDeadline(time.Now().Add(5 * time.Second))
	s, cconn := tls.Server(a, serverCfg), tls.Client(b, clientCfg)
	done := make(chan error, 1)
	go func() { done <- s.Handshake() }()
	if err = cconn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	state := cconn.ConnectionState()
	if len(state.PeerCertificates) != 1 || digest(state.PeerCertificates[0].Raw) != c.Leaf || digest(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != c.SPKI {
		t.Fatal("TLS actual leaf/SPKI differs")
	}
	if !keyShape(state.PeerCertificates[0].PublicKey, item.Profile.KeyAlgorithm, item.Profile.KeyBits) {
		t.Fatal("TLS actual key differs")
	}
	return state
}
func TestRSA3072TLS12AndEC384TLS13(t *testing.T) {
	issuerKey, issuer := fixtureAuthority(t)
	dir := t.TempDir()
	p := sampleProfile("one", "k1", "i1", "RSA", 3072, false)
	p.MinTLS = "TLSv1.2"
	p.MaxTLS = ptr("TLSv1.2")
	p.ObservedTLS = ptr("TLSv1.2")
	p.ObservedCipher = ptr("ECDHE-RSA-AES256-GCM-SHA384")
	one := fixtureCert(t, p, keyPair("RSA", 3072), issuerKey, issuer)
	c := makeCredential(one, dir)
	state := actualHandshake(t, one, c)
	if state.Version != tls.VersionTLS12 || state.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 {
		t.Fatal("source TLS1.2 fidelity")
	}
	p2 := sampleProfile("two", "k2", "i1", "EC", 384, false)
	two := fixtureCert(t, p2, keyPair("EC", 384), issuerKey, issuer)
	c2 := makeCredential(two, dir)
	if c.Issuer != c2.Issuer || c.SPKI == c2.SPKI || c.Leaf == c2.Leaf {
		t.Fatal("source rotation/issuer reuse relation")
	}
	state = actualHandshake(t, two, c2)
	if state.Version != tls.VersionTLS13 {
		t.Fatal("source TLS1.3 fidelity")
	}
	t.Log("Actual TLS1.2 RSA3072 source cipher reproduced and TLS1.3 EC384; common generated issuer and changed leaf/SPKI verified")
}
func TestSharedLeafAcrossListenersAndRounds(t *testing.T) {
	issuerKey, issuer := fixtureAuthority(t)
	p := sampleProfile("shared", "sharedKey", "issuer", "EC", 256, false)
	item := fixtureCert(t, p, keyPair("EC", 256), issuerKey, issuer)
	dir := t.TempDir()
	a := makeCredential(item, dir)
	// Simulate separated target nodes receiving the same source certificate
	// identity from one controller/registry, with distinct listener ports.
	different := item
	different.Port = 8502
	b := makeCredential(different, dir)
	if a.Leaf != b.Leaf || a.SPKI != b.SPKI || a.Issuer != b.Issuer || a.SyntheticPrivateKey != b.SyntheticPrivateKey {
		t.Fatal("shared source leaf unexpectedly regenerated")
	}
	different.credential = b
	seeded := installCredential(different, t.TempDir())
	if seeded.SyntheticPrivateKey != "" || strings.Contains(string(encoded(seeded)), "PRIVATE KEY") || seeded.Profile.PublicDER != nil {
		t.Fatal("seed proof retained secret/raw DER")
	}
	t.Log("Same source leaf yields byte-equal fresh leaf and SPKI across two listener roles; seed output strips synthetic key")
}
func TestDistinctLeavesCanShareKey(t *testing.T) {
	issuerKey, issuer := fixtureAuthority(t)
	leafKey := keyPair("EC", 256)
	p1 := sampleProfile("leaf1", "sameKey", "issuer", "EC", 256, false)
	p2 := sampleProfile("leaf2", "sameKey", "issuer", "EC", 256, false)
	a := fixtureCert(t, p1, leafKey, issuerKey, issuer)
	b := fixtureCert(t, p2, leafKey, issuerKey, issuer)
	dir := t.TempDir()
	x := makeCredential(a, dir)
	y := makeCredential(b, dir)
	if a.SourceLeaf == b.SourceLeaf || x.Leaf == y.Leaf || x.SPKI != y.SPKI || x.Issuer != y.Issuer {
		t.Fatal("same key renewed leaf relation lost")
	}
}
func TestSelfSignedAndUnmeasuredHybrid(t *testing.T) {
	p := sampleProfile("self", "selfKey", "selfIssuer", "EC", 256, true)
	p.ConfiguredGroup = ptr("X25519MLKEM768")
	p.GroupApplied = false
	a := fixtureCert(t, p, keyPair("EC", 256), nil, nil)
	c := makeCredential(a, t.TempDir())
	if c.Leaf != c.Issuer || c.SourceSPKIActual == nil || *c.SourceSPKIActual != *p.SourceSPKI {
		t.Fatal("self-signed relation or actual SPKI")
	}
	state := actualHandshake(t, a, c)
	if state.Version != tls.VersionTLS13 {
		t.Fatal("TLS1.3")
	}
	if len(tlsProfile(p).CurvePreferences) != 3 || p.ObservedGroup != nil {
		t.Fatal("unknown source hybrid was presented as measured")
	}
	t.Log("Self-signed source leaf anchor preserved, unsupported/unmeasured hybrid declaration uses explicit classical fallback")
}
func TestContradictorySourceProfileRejected(t *testing.T) {
	issuerKey, issuer := fixtureAuthority(t)
	p := sampleProfile("one", "k", "i", "EC", 256, false)
	item := fixtureCert(t, p, keyPair("EC", 256), issuerKey, issuer)
	expectPanic(t, func() { item.Profile.KeyBits = 384; item.Profile.Curve = ptr("P-384"); validateProfile(item) })
}
func TestContradictorySPKIGroupingRejected(t *testing.T) {
	dir := t.TempDir()
	fingerprint := strings.Repeat("a", 64)
	relate(dir, "spki", "one", ptr(fingerprint))
	expectPanic(t, func() { relate(dir, "spki", "other", ptr(fingerprint)) })
}
func TestObservedSourceProfilesIfProvided(t *testing.T) {
	path := os.Getenv("QZ_ESTATE_TLS_OBSERVED_JSON")
	if path == "" {
		t.Skip("optional real sealed public profile receipts not supplied")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string][]endpoint
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for tag, items := range cases {
		t.Run(tag, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "registry")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			leafs := map[string]credential{}
			groupKeys := map[string]string{}
			groupRoots := map[string]string{}
			for _, item := range items {
				c := makeCredential(item, dir)
				state := actualHandshake(t, item, c)
				if prior, ok := leafs[item.SourceLeaf]; ok && (prior.Leaf != c.Leaf || prior.SPKI != c.SPKI || prior.Issuer != c.Issuer) {
					t.Fatal("actual source leaf equivalence not preserved")
				}
				leafs[item.SourceLeaf] = c
				if prior, ok := groupKeys[item.Profile.KeyIdentity]; ok && prior != c.SPKI {
					t.Fatal("actual source key relation lost")
				}
				groupKeys[item.Profile.KeyIdentity] = c.SPKI
				if prior, ok := groupRoots[item.Profile.IssuerIdentity]; ok && prior != c.Issuer {
					t.Fatal("actual source issuer relation lost")
				}
				groupRoots[item.Profile.IssuerIdentity] = c.Issuer
				if item.Profile.ObservedTLS != nil && state.Version != version(*item.Profile.ObservedTLS) {
					t.Fatal("actual observed source TLS version differs")
				}
			}
			runtimeLeafs := map[string]bool{}
			for _, c := range leafs {
				runtimeLeafs[c.Leaf] = true
			}
			runtimeKeys := map[string]bool{}
			for _, v := range groupKeys {
				runtimeKeys[v] = true
			}
			runtimeRoots := map[string]bool{}
			for _, v := range groupRoots {
				runtimeRoots[v] = true
			}
			if len(runtimeLeafs) != len(leafs) || len(runtimeKeys) != len(groupKeys) || len(runtimeRoots) != len(groupRoots) {
				t.Fatal("distinct source credential groups collapsed")
			}
			t.Logf("actual source-bound profile rows=%d, distinct observed source leaf=%d, key groups=%d, authority groups=%d; actual newly generated TLS handshakes (pipe, no Docker)", len(items), len(leafs), len(groupKeys), len(groupRoots))
		})
	}
}

func TestF01ExactTLS12HTTPServe(t *testing.T) {
	for _, disableHTTP2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("disableHTTP2=%v", disableHTTP2), func(t *testing.T) {
			caKey, ca := fixtureAuthority(t)
			p := sampleProfile("one", "k1", "i1", "RSA", 2048, false)
			p.MinTLS = "TLSv1.2"
			p.MaxTLS = ptr("TLSv1.2")
			p.ObservedTLS = ptr("TLSv1.2")
			p.ObservedCipher = ptr("ECDHE-RSA-AES256-GCM-SHA384")
			p.ConfiguredGroup = ptr("P-256")
			item := fixtureCert(t, p, keyPair("RSA", 2048), caKey, ca)
			credential := makeCredential(item, t.TempDir())
			cert, err := tls.X509KeyPair([]byte(credential.Public), []byte(credential.SyntheticPrivateKey))
			if err != nil {
				t.Fatal(err)
			}
			status := report{"node-02", 1, item.Alias, digest([]byte("fixture manifest"))}
			body := string(encoded(status))
			handler := http.NewServeMux()
			handler.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, body)
			})
			srv := estateHTTPServer(p, cert, handler)
			if !disableHTTP2 {
				// Explicitly recreate original net/http automatic HTTP/2 setup.
				srv.TLSNextProto = nil
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			defer srv.Close()
			done := make(chan error, 1)
			stop := make(chan os.Signal, 1)
			if disableHTTP2 {
				go func() { done <- serveEstateTLS([]*http.Server{srv}, []net.Listener{l}, stop) }()
			} else {
				go func() { done <- srv.ServeTLS(l, "", "") }()
			}
			if !disableHTTP2 {
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), "HTTP/2-required AES_128_GCM_SHA256") {
						t.Fatalf("unexpected ServeTLS result %v", err)
					}
					t.Logf("pre-repair real ServeTLS fails before any Accept: %v", err)
				case <-time.After(time.Second):
					t.Fatal("pre-repair ServeTLS error did not appear")
				}
				return
			}
			client := tlsProfile(p)
			client.ServerName = item.DNS
			client.RootCAs = x509.NewCertPool()
			client.RootCAs.AppendCertsFromPEM([]byte(credential.Authority))
			wire, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), client)
			if err != nil {
				t.Fatal(err)
			}
			defer wire.Close()
			wire.SetDeadline(time.Now().Add(4 * time.Second))
			if _, err := fmt.Fprintf(wire, "GET /status HTTP/1.0\r\nHost: %s\r\n\r\n", item.DNS); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(wire), &http.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			content, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
			if err != nil {
				t.Fatal(err)
			}
			state := wire.ConnectionState()
			if resp.StatusCode != 200 || string(content) != body || state.Version != tls.VersionTLS12 || state.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 || state.CurveID != tls.CurveP256 {
				t.Fatalf("unexpected status %v response %s TLS %+v", resp.StatusCode, content, state)
			}
			stop <- os.Interrupt
			if err := <-done; err != nil {
				t.Fatalf("normal shutdown: %v", err)
			}
			t.Logf("HTTP1-only repair: actual loopback TCP HTTP/1.0 %d, %s, %s, %s; response=%s", resp.StatusCode, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), state.CurveID, content)
		})
	}
}

func TestClosedListenerFailsSupervision(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{TLSConfig: &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, net.ErrClosed }}, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	defer srv.Close()
	result := make(chan error, 1)
	go func() { result <- serveEstateTLS([]*http.Server{srv}, []net.Listener{l}, make(chan os.Signal)) }()
	select {
	case err := <-result:
		if err == nil || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("unexpected failure: %v", err)
		}
		t.Logf("unexpected closed-listener failure propagated: %v", err)
	case <-time.After(time.Second):
		t.Fatal("closed listener silently ignored")
	}
}
