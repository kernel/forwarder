// Copyright 2015 Google Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mitm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"
)

func TestMITM(t *testing.T) {
	const exampleHostname = "example.com"

	ctx := context.Background()

	ca, priv, err := NewAuthority("martian.proxy", "Martian Authority", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewAuthority(): got %v, want no error", err)
	}

	c, err := NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("NewConfig(): got %v, want no error", err)
	}

	c.SetValidity(20 * time.Hour)
	c.SetOrganization("Test Organization")

	protos := []string{"http/1.1"}

	conf := c.TLS(ctx)
	if got := conf.NextProtos; !reflect.DeepEqual(got, protos) {
		t.Errorf("conf.NextProtos: got %v, want %v", got, protos)
	}
	if conf.InsecureSkipVerify {
		t.Error("conf.InsecureSkipVerify: got true, want false")
	}

	// Simulate a TLS connection without SNI.
	clientHello := &tls.ClientHelloInfo{
		ServerName: "",
	}

	if _, err := conf.GetCertificate(clientHello); err == nil {
		t.Fatal("conf.GetCertificate(): got nil, want error")
	}

	// Simulate a TLS connection with SNI.
	clientHello.ServerName = exampleHostname

	tlsc, err := conf.GetCertificate(clientHello)
	if err != nil {
		t.Fatalf("conf.GetCertificate(): got %v, want no error", err)
	}

	x509c := tlsc.Leaf
	if got, want := x509c.Subject.CommonName, exampleHostname; got != want {
		t.Errorf("x509c.Subject.CommonName: got %q, want %q", got, want)
	}

	conf = c.TLSForHost(ctx, exampleHostname)
	if got := conf.NextProtos; !reflect.DeepEqual(got, protos) {
		t.Errorf("conf.NextProtos: got %v, want %v", got, protos)
	}

	// Set SNI, takes precedence over host.
	clientHello.ServerName = "google.com"
	tlsc, err = conf.GetCertificate(clientHello)
	if err != nil {
		t.Fatalf("conf.GetCertificate(): got %v, want no error", err)
	}

	x509c = tlsc.Leaf
	if got, want := x509c.Subject.CommonName, "google.com"; got != want {
		t.Errorf("x509c.Subject.CommonName: got %q, want %q", got, want)
	}

	// Reset SNI to fallback to hostname.
	clientHello.ServerName = ""
	tlsc, err = conf.GetCertificate(clientHello)
	if err != nil {
		t.Fatalf("conf.GetCertificate(): got %v, want no error", err)
	}

	x509c = tlsc.Leaf
	if got, want := x509c.Subject.CommonName, exampleHostname; got != want {
		t.Errorf("x509c.Subject.CommonName: got %q, want %q", got, want)
	}
}

func TestCert(t *testing.T) {
	const exampleHostname = "example.com"

	ctx := context.Background()

	ca, priv, err := NewAuthority("martian.proxy", "Martian Authority", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewAuthority(): got %v, want no error", err)
	}

	c, err := NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("NewConfig(): got %v, want no error", err)
	}

	tlsc, err := c.cert(ctx, exampleHostname)
	if err != nil {
		t.Fatalf("c.cert(%q): got %v, want no error", exampleHostname, err)
	}

	if tlsc.Certificate == nil {
		t.Error("tlsc.Certificate: got nil, want certificate bytes")
	}
	if tlsc.PrivateKey == nil {
		t.Error("tlsc.PrivateKey: got nil, want private key")
	}

	x509c := tlsc.Leaf
	if x509c == nil {
		t.Fatal("x509c: got nil, want *x509.Certificate")
	}

	if got := x509c.SerialNumber; got.Cmp(MaxSerialNumber) >= 0 {
		t.Errorf("x509c.SerialNumber: got %v, want <= MaxSerialNumber", got)
	}
	if got, want := x509c.Subject.CommonName, exampleHostname; got != want {
		t.Errorf("X509c.Subject.CommonName: got %q, want %q", got, want)
	}
	if err := x509c.VerifyHostname(exampleHostname); err != nil {
		t.Errorf("x509c.VerifyHostname(%q): got %v, want no error", exampleHostname, err)
	}

	if got, want := x509c.Subject.Organization, []string{"Martian Proxy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("x509c.Subject.Organization: got %v, want %v", got, want)
	}

	if got := x509c.SubjectKeyId; got == nil {
		t.Error("x509c.SubjectKeyId: got nothing, want key ID")
	}
	if !x509c.BasicConstraintsValid {
		t.Error("x509c.BasicConstraintsValid: got false, want true")
	}

	if got, want := x509c.KeyUsage, x509.KeyUsageKeyEncipherment; got&want == 0 {
		t.Error("x509c.KeyUsage: got nothing, want to include x509.KeyUsageKeyEncipherment")
	}
	if got, want := x509c.KeyUsage, x509.KeyUsageDigitalSignature; got&want == 0 {
		t.Error("x509c.KeyUsage: got nothing, want to include x509.KeyUsageDigitalSignature")
	}

	want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if got := x509c.ExtKeyUsage; !reflect.DeepEqual(got, want) {
		t.Errorf("x509c.ExtKeyUsage: got %v, want %v", got, want)
	}

	if got, want := x509c.DNSNames, []string{exampleHostname}; !reflect.DeepEqual(got, want) {
		t.Errorf("x509c.DNSNames: got %v, want %v", got, want)
	}

	before := time.Now().Add(-2 * time.Hour)
	if got := x509c.NotBefore; before.After(got) {
		t.Errorf("x509c.NotBefore: got %v, want after %v", got, before)
	}

	after := time.Now().Add(2 * time.Hour)
	if got := x509c.NotAfter; after.Before(got) {
		t.Errorf("x509c.NotAfter: got %v, want before %v", got, want)
	}

	// Retrieve cached certificate.
	tlsc2, err := c.cert(ctx, exampleHostname)
	if err != nil {
		t.Fatalf("c.cert(%q): got %v, want no error", exampleHostname, err)
	}
	if tlsc != tlsc2 {
		t.Error("tlsc2: got new certificate, want cached certificate")
	}

	// TLS certificate for IP.
	tlsc, err = c.cert(ctx, "10.0.0.1:8227")
	if err != nil {
		t.Fatalf("c.cert(%q): got %v, want no error", "10.0.0.1:8227", err)
	}
	x509c = tlsc.Leaf

	if got, want := len(x509c.IPAddresses), 1; got != want {
		t.Fatalf("len(x509c.IPAddresses): got %d, want %d", got, want)
	}

	if got, want := x509c.IPAddresses[0], net.ParseIP("10.0.0.1"); !got.Equal(want) {
		t.Fatalf("x509c.IPAddresses: got %v, want %v", got, want)
	}
}

func TestLeafOptions(t *testing.T) {
	const host = "example.com"

	ca, priv, err := NewAuthority("martian.proxy", "Martian Authority", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewAuthority(): got %v, want no error", err)
	}
	c, err := NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("NewConfig(): got %v, want no error", err)
	}
	// The CONNECT request's header picks the leaf, the way an embedding proxy
	// would pick it from what it knows about the client.
	c.SetLeafOptions(func(connect *http.Request) LeafOptions {
		switch connect.Header.Get("X-Leaf") {
		case "ecdsa":
			return LeafOptions{ECDSA: true}
		case "ecdsa-alone":
			return LeafOptions{ECDSA: true, OmitCA: true}
		case "rsa-alone":
			return LeafOptions{OmitCA: true}
		}
		return LeafOptions{}
	})

	roots := x509.NewCertPool()
	roots.AddCert(ca)

	tests := []struct {
		leaf      string
		wantECDSA bool
		wantChain int
	}{
		{leaf: "", wantChain: 2},
		{leaf: "ecdsa", wantECDSA: true, wantChain: 2},
		{leaf: "ecdsa-alone", wantECDSA: true, wantChain: 1},
		{leaf: "rsa-alone", wantChain: 1},
	}
	leaves := map[string]*x509.Certificate{}
	for _, tt := range tests {
		t.Run("leaf="+tt.leaf, func(t *testing.T) {
			connect, err := http.NewRequest(http.MethodConnect, "//"+host+":443", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			connect.Host = host + ":443"
			connect.Header.Set("X-Leaf", tt.leaf)

			// A full handshake against a client that trusts only the CA: the
			// leaf must verify whether or not the CA certificate was sent.
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			server := tls.Server(serverConn, c.TLSForConnect(connect))
			go server.Handshake() //nolint:errcheck // the client side reports a failed handshake
			client := tls.Client(clientConn, &tls.Config{ServerName: host, RootCAs: roots})
			if err := client.Handshake(); err != nil {
				t.Fatalf("client.Handshake(): got %v, want no error", err)
			}

			peer := client.ConnectionState().PeerCertificates
			if got := len(peer); got != tt.wantChain {
				t.Errorf("certificates sent: got %d, want %d", got, tt.wantChain)
			}
			_, isECDSA := peer[0].PublicKey.(*ecdsa.PublicKey)
			if isECDSA != tt.wantECDSA {
				t.Errorf("ECDSA leaf key: got %t, want %t", isECDSA, tt.wantECDSA)
			}
			if tt.wantECDSA && peer[0].PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P384() {
				t.Error("leaf key curve: want P-384")
			}
			wantUsage := x509.KeyUsageDigitalSignature
			if !tt.wantECDSA {
				wantUsage |= x509.KeyUsageKeyEncipherment
			}
			if got := peer[0].KeyUsage; got != wantUsage {
				t.Errorf("leaf key usage: got %v, want %v", got, wantUsage)
			}
			leaves[tt.leaf] = peer[0]

			// The next connection with the same options reuses the leaf.
			again, err := c.TLSForConnect(connect).GetCertificate(&tls.ClientHelloInfo{ServerName: host})
			if err != nil {
				t.Fatalf("GetCertificate(): got %v, want no error", err)
			}
			if !again.Leaf.Equal(peer[0]) {
				t.Error("second connection with the same options: got a new leaf, want the cached one")
			}
		})
	}
	// Each combination has its own cache entry for the host.
	for a, la := range leaves {
		for b, lb := range leaves {
			if a != b && la.Equal(lb) {
				t.Errorf("leaf %q and leaf %q share a certificate", a, b)
			}
		}
	}
}

func TestSerialNumberFitsRFC5280(t *testing.T) {
	ca, priv, err := NewAuthority("martian.proxy", "Martian Authority", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewAuthority(): got %v, want no error", err)
	}
	c, err := NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("NewConfig(): got %v, want no error", err)
	}
	// A serial number is a DER INTEGER, which gains a sign octet when the top
	// bit of the value is set: half of all 160-bit values need 21 octets.
	for i := range 200 {
		tlsc, err := c.cert(context.Background(), fmt.Sprintf("host-%d.example.com", i))
		if err != nil {
			t.Fatalf("c.cert(): got %v, want no error", err)
		}
		der, err := asn1.Marshal(tlsc.Leaf.SerialNumber)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(der) - 2; got > 20 {
			t.Fatalf("serial number of leaf %d: got %d octets, want at most 20", i, got)
		}
	}
}
