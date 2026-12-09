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
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime/metrics"
	"slices"
	"testing"
	"time"
)

// TestCollectParsesACertificateWithURIsOnEveryEncounter checks that Collect
// treats a certificate with a URI the same as crypto/x509 treats each block:
// parsing a URI consults GODEBUG=urlstrictcolons, so a compatibility counter
// must advance once per encountered block, as it does for a direct parse.
func TestCollectParsesACertificateWithURIsOnEveryEncounter(t *testing.T) {
	// The old rule accepts a colon in the host of an http or https URL and
	// counts each acceptance.
	t.Setenv("GODEBUG", "urlstrictcolons=0")
	for _, uri := range []string{
		"https://example.com:443:443/",
		"https://user@example.com:443:443/path",
	} {
		t.Run(uri, func(t *testing.T) {
			der := makeRootWithURIs(t, uri)
			dir := t.TempDir()
			file := filepath.Join(dir, "bundle.pem")
			t.Setenv("SSL_CERT_FILE", file)
			t.Setenv("SSL_CERT_DIR", filepath.Join(dir, "empty"))

			type parseCounts struct {
				collect, direct uint64
			}

			// measure returns the counter delta of Collect and of a direct
			// parse of each block of a bundle that holds the root n times.
			measure := func(n int) parseCounts {
				var counts parseCounts
				var block []byte
				for range n {
					block = append(block, encodePEM(der)...)
				}
				if err := os.WriteFile(file, block, 0o600); err != nil {
					t.Fatal(err)
				}
				before := urlstrictcolonsEvents(t)
				roots, err := Collect(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.ContainsFunc(roots, func(root []byte) bool { return bytes.Equal(root, der) }) || len(dedupe(roots)) != len(roots) {
					t.Fatalf("Collect() = %d roots (%d distinct); want the URI root once", len(roots), len(dedupe(roots)))
				}
				counts.collect = urlstrictcolonsEvents(t) - before
				before = urlstrictcolonsEvents(t)
				if got := len(ParsePEM(block)); got != n {
					t.Fatalf("ParsePEM() returned %d blocks; want %d", got, n)
				}
				counts.direct = urlstrictcolonsEvents(t) - before
				return counts
			}
			one, three := measure(1), measure(3)
			// The system stores of macOS and Windows add the same count to
			// both measurements, so compare the growth with the bundle.
			if three.direct <= one.direct {
				t.Fatalf("direct parser did not exercise urlstrictcolons: counts %d, %d", one.direct, three.direct)
			}
			if got, want := three.collect-one.collect, three.direct-one.direct; got != want {
				t.Errorf("two more blocks of a URI root add %d urlstrictcolons events through Collect; a direct parse adds %d", got, want)
			}
		})
	}
}

func urlstrictcolonsEvents(t *testing.T) uint64 {
	t.Helper()
	sample := []metrics.Sample{{Name: "/godebug/non-default-behavior/urlstrictcolons:events"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}

// makeRootWithURIs returns the DER of a new self-signed CA certificate that
// has uri as its only URI name.
func makeRootWithURIs(t *testing.T, uri string) []byte {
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
