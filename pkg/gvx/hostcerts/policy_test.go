// Copyright 2026 The gVisor Authors.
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

package hostcerts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime/metrics"
	"slices"
	"testing"
	"time"
)

const (
	urlStrictColonsMetric    = "/godebug/non-default-behavior/urlstrictcolons:events"
	x509NegativeSerialMetric = "/godebug/non-default-behavior/x509negativeserial:events"
)

// TestCollectParsesACertificateWithURIsOnEveryEncounter verifies that Collect
// parses a certificate with a URI on every encounter. Parsing a URI consults
// GODEBUG=urlstrictcolons and must advance its counter once per block.
func TestCollectParsesACertificateWithURIsOnEveryEncounter(t *testing.T) {
	// urlstrictcolons=0 accepts extra colons in an http or https host and
	// counts each acceptance.
	t.Setenv("GODEBUG", "urlstrictcolons=0")
	for _, uri := range []string{
		"https://example.com:443:443/",
		"https://user@example.com:443:443/path",
	} {
		t.Run(uri, func(t *testing.T) {
			der := makeRootWithURI(t, uri)
			assertCollectMatchesDirectMetric(t, der, urlStrictColonsMetric)
		})
	}
}

// TestCollectParsesNegativeSerialCertificateOnEveryEncounter verifies that
// Collect parses negative-serial certificates on every encounter and obeys
// GODEBUG=x509negativeserial toggles.
func TestCollectParsesNegativeSerialCertificateOnEveryEncounter(t *testing.T) {
	der := makeRootWithNegativeSerial(t, "Negative Serial CA")

	t.Run("rejected under default policy", func(t *testing.T) {
		t.Setenv("GODEBUG", "x509negativeserial=0")
		var c rootCollector
		c.addDER(der)
		if len(c.roots) != 0 {
			t.Fatalf("addDER accepted negative-serial certificate with x509negativeserial=0")
		}
	})

	t.Run("counted on every encounter when enabled", func(t *testing.T) {
		t.Setenv("GODEBUG", "x509negativeserial=1")
		assertCollectMatchesDirectMetric(t, der, x509NegativeSerialMetric)
	})
}

// assertCollectMatchesDirectMetric verifies that Collect advances metricName by
// the same per-block delta as ParsePEM on repeated copies of der.
func assertCollectMatchesDirectMetric(t *testing.T, der []byte, metricName string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "bundle.pem")
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", filepath.Join(dir, "empty"))

	type parseCounts struct {
		collect, direct uint64
	}

	// measure returns the metricName delta for Collect and ParsePEM on a bundle
	// containing der n times.
	measure := func(n int) parseCounts {
		var counts parseCounts
		var block []byte
		for range n {
			block = append(block, encodePEM(der)...)
		}
		if err := os.WriteFile(file, block, 0o600); err != nil {
			t.Fatal(err)
		}
		before := godebugEvents(t, metricName)
		roots, err := Collect(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(roots, func(root []byte) bool { return bytes.Equal(root, der) }) || len(dedupe(roots)) != len(roots) {
			t.Fatalf("Collect() = %d roots (%d distinct); want the policy-sensitive root once", len(roots), len(dedupe(roots)))
		}
		counts.collect = godebugEvents(t, metricName) - before
		before = godebugEvents(t, metricName)
		if got := len(ParsePEM(block)); got != n {
			t.Fatalf("ParsePEM() returned %d blocks; want %d", got, n)
		}
		counts.direct = godebugEvents(t, metricName) - before
		return counts
	}
	one, three := measure(1), measure(3)
	// macOS and Windows system stores add the same baseline to one.collect and
	// three.collect. Comparing the delta cancels that baseline.
	if three.direct <= one.direct {
		t.Fatalf("direct parser did not exercise %s: counts %d, %d", metricName, one.direct, three.direct)
	}
	if got, want := three.collect-one.collect, three.direct-one.direct; got != want {
		t.Errorf("two more blocks add %d %s events through Collect; ParsePEM adds %d", got, metricName, want)
	}
}

func godebugEvents(t *testing.T, metricName string) uint64 {
	t.Helper()
	sample := []metrics.Sample{{Name: metricName}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		t.Fatalf("metric %s has kind %v, want uint64", metricName, sample[0].Value.Kind())
	}
	return sample[0].Value.Uint64()
}

// makeRootWithURI returns the DER of a new self-signed CA certificate that has
// uri as its only URI name.
func makeRootWithURI(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "URI CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		URIs:                  []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// makeIntermediateWithURI returns the DER of a non-self-signed CA certificate
// with uri as its only URI name.
func makeIntermediateWithURI(t *testing.T, name, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name + " root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := *caTmpl
	tmpl.SerialNumber = big.NewInt(2)
	tmpl.Subject = pkix.Name{CommonName: name}
	tmpl.URIs = []*url.URL{u}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, caTmpl, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// makeRootWithNegativeSerial returns the DER of a self-signed CA certificate
// whose ASN.1 serial number is negative.
func makeRootWithNegativeSerial(t *testing.T, name string) []byte {
	t.Helper()
	base := makeRoot(t, name)

	var cert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm asn1.RawValue
		SignatureValue     asn1.RawValue
	}
	if _, err := asn1.Unmarshal(base, &cert); err != nil {
		t.Fatalf("unmarshal certificate: %v", err)
	}
	// Parse TBSCertificate children manually so all trailing fields survive verbatim.
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(cert.TBSCertificate.FullBytes, &seq); err != nil {
		t.Fatalf("unmarshal tbs sequence: %v", err)
	}
	rest := seq.Bytes
	var ver asn1.RawValue
	rest, err := asn1.Unmarshal(rest, &ver)
	if err != nil {
		t.Fatalf("unmarshal tbs version: %v", err)
	}
	var oldSerial asn1.RawValue
	rest, err = asn1.Unmarshal(rest, &oldSerial)
	if err != nil {
		t.Fatalf("unmarshal tbs serial: %v", err)
	}
	negSerialBytes, err := asn1.Marshal(big.NewInt(-127))
	if err != nil {
		t.Fatalf("marshal negative serial: %v", err)
	}
	var newTBSBody []byte
	newTBSBody = append(newTBSBody, ver.FullBytes...)
	newTBSBody = append(newTBSBody, negSerialBytes...)
	newTBSBody = append(newTBSBody, rest...)
	newTBS, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      newTBSBody,
	})
	if err != nil {
		t.Fatalf("marshal tbs: %v", err)
	}
	var outBody []byte
	outBody = append(outBody, newTBS...)
	outBody = append(outBody, cert.SignatureAlgorithm.FullBytes...)
	outBody = append(outBody, cert.SignatureValue.FullBytes...)
	out, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      outBody,
	})
	if err != nil {
		t.Fatalf("marshal certificate: %v", err)
	}
	return out
}
