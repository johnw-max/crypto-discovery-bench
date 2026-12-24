package main

import (
    "crypto/tls"
    "crypto/x509"
    "net"
    "strings"
    "testing"
    "time"
)

func TestArchiveSourceGroupAndALPN(t *testing.T) {
    restricted := "origin-second.test"
    ordinary := "origin-first.test"
    leaves := []certificateSpec{
        {SourceLeaf: strings.Repeat("1",64), SourceSPKI: strings.Repeat("2",64), SourceIssuer: strings.Repeat("3",64), SourceAnchor: strings.Repeat("4",64), Names: []string{restricted}},
        {SourceLeaf: strings.Repeat("5",64), SourceSPKI: strings.Repeat("6",64), SourceIssuer: strings.Repeat("3",64), SourceAnchor: strings.Repeat("4",64), Names: []string{ordinary}},
    }
    cred := issue(leaves)
    snapshot := &round{stage:1, routes: map[string]route{}}
    root := x509.NewCertPool()
    for i, spec := range leaves {
        material := cred[spec.SourceLeaf]
        pair, err := tls.X509KeyPair([]byte(material.Chain), []byte(material.Key))
        if err != nil { t.Fatal(err) }
        group := ""
        if i == 0 { group = "P-256" }
        snapshot.routes[spec.Names[0]] = route{item:channel{DNS:spec.Names[0], Group:group}, cert:pair}
        if !root.AppendCertsFromPEM([]byte(material.Trust)) { t.Fatal("invalid source fixture trust") }
    }
    srv, err := net.Listen("tcp", "127.0.0.1:0")
    if err != nil { t.Fatal(err) }
    defer srv.Close()
    done := make(chan error,4)
    go func() {
        for i:=0;i<4;i++ {
            raw,e:=srv.Accept()
            if e!=nil { done<-e; return }
            go func(raw net.Conn) {
                wire:=tls.Server(raw,archiveTLSConfig(snapshot))
                defer wire.Close()
                wire.SetDeadline(time.Now().Add(3*time.Second))
                done<-wire.Handshake()
            }(raw)
        }
    }()
    cases:=[]struct{name string;group tls.CurveID;version uint16;expected bool}{
        {restricted,tls.CurveP256,tls.VersionTLS13,true},
        {restricted,tls.X25519,tls.VersionTLS13,false},
        {ordinary,tls.X25519,tls.VersionTLS13,true},
        {restricted,tls.CurveP256,tls.VersionTLS12,true},
    }
    for _, c:=range cases {
        conn,e:=tls.DialWithDialer(&net.Dialer{Timeout:3*time.Second},"tcp",srv.Addr().String(),&tls.Config{
            ServerName:c.name, RootCAs:root, MinVersion:c.version, MaxVersion:c.version,
            CurvePreferences:[]tls.CurveID{c.group},NextProtos:[]string{"h2","http/1.1"},
        })
        if !c.expected {
            if e==nil {conn.Close();t.Fatalf("restricted origin accepted X25519-only")}
            if !strings.Contains(e.Error(),"remote error: tls: handshake failure"){t.Fatalf("unexpected negative control error: %v",e)}
            if serverErr:=<-done;serverErr==nil {t.Fatal("server did not reject restricted group")}
            t.Logf("restricted origin rejected X25519-only: %v",e)
            continue
        }
        if e!=nil {t.Fatalf("valid restricted/default group failed: %v",e)}
        state:=conn.ConnectionState()
        proof:=connectionTransport(state)
        if proof.ALPN!="http/1.1" || state.Version!=c.version {
            conn.Close();t.Fatalf("unexpected actual protocol %v",proof)
        }
        leaf:=state.PeerCertificates[0]
        want:=cred[leaves[0].SourceLeaf]
        if c.name==ordinary {want=cred[leaves[1].SourceLeaf]}
        if sha(leaf.Raw)!=want.Leaf || sha(leaf.RawSubjectPublicKeyInfo)!=want.SPKI {
            conn.Close();t.Fatal("wrong SNI leaf or SPKI")
        }
        conn.Close()
        if serverErr:=<-done;serverErr!=nil {t.Fatal(serverErr)}
        t.Logf("%s %s forced %s negotiated %+v",c.name,tls.VersionName(c.version),c.group,proof)
    }
}
