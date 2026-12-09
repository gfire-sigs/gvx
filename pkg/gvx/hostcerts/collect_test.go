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
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestCollectReadsTheSystemRoots(t *testing.T) {
	roots, err := Collect(context.Background(), nil)
	if err != nil {
		t.Fatalf("Collect on %s: %v", runtime.GOOS, err)
	}
	if len(roots) < 5 {
		t.Fatalf("Collect returned %d roots, want the system roots of the host", len(roots))
	}
	for i, der := range roots {
		if !validDER(der) {
			t.Fatalf("root %d is not a certificate", i)
		}
	}
	if got := dedupe(roots); len(got) != len(roots) {
		t.Errorf("Collect returned %d roots and %d distinct roots", len(roots), len(got))
	}
}

// TestCollectAddsTheRootOfSSLCertFile is the hook of the end-to-end tests: a
// test CA that SSL_CERT_FILE names must reach the guest on every host OS.
func TestCollectAddsTheRootOfSSLCertFile(t *testing.T) {
	testRoot := makeRoot(t, "test CA")
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pemOf(testRoot), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", file)

	roots, err := Collect(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(roots, func(der []byte) bool { return bytes.Equal(der, testRoot) }) {
		t.Errorf("Collect did not return the root of SSL_CERT_FILE among %d roots", len(roots))
	}
}

func TestCollectWarnsAboutAFailedSourceAndKeepsTheOthers(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "missing.pem"))
	var warnings strings.Builder
	roots, err := Collect(context.Background(), &warnings)
	if runtime.GOOS == "linux" {
		// An explicit file that is missing does not stop Go from reading the
		// system directories; a minimal container has none.
		if err != nil {
			t.Skipf("the host has no certificate directory: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	if len(roots) == 0 || !strings.Contains(warnings.String(), "missing.pem") {
		t.Errorf("Collect = %d roots, warnings %q; want roots and a warning that names the file", len(roots), warnings.String())
	}
}

func TestCollectFailsWhenNoSourceHasACertificate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("macOS and Windows always have system roots")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", dir)
	if _, err := Collect(context.Background(), nil); err == nil {
		t.Fatal("Collect returned no error although no source has a certificate")
	}
}

func TestCollectReadsChangedSourcesOnEveryCall(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bundle.pem")
	extra := filepath.Join(dir, "extra.pem")
	first, second := makeRoot(t, "first"), makeRoot(t, "second")
	invalid := []byte("not a certificate")
	t.Setenv("SSL_CERT_FILE", file)
	t.Setenv("SSL_CERT_DIR", dir)

	hasRoot := func(roots [][]byte, want []byte) bool {
		return slices.ContainsFunc(roots, func(der []byte) bool { return bytes.Equal(der, want) })
	}

	// SSL_CERT_DIR includes the file already read through SSL_CERT_FILE.
	if err := os.WriteFile(file, pemOf(first, invalid, first, invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extra, pemOf(first, second, invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := Collect(t.Context(), nil)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if runtime.GOOS == "linux" {
		if !sameDER(roots, [][]byte{first, second}) {
			t.Fatalf("Collect() = %d roots; want [first second]", len(roots))
		}
	} else {
		if !hasRoot(roots, first) || !hasRoot(roots, second) || hasRoot(roots, invalid) || len(dedupe(roots)) != len(roots) {
			t.Fatalf("Collect() = %d roots (%d distinct); want first and second present without invalid or duplicates", len(roots), len(dedupe(roots)))
		}
	}

	if err := os.WriteFile(file, pemOf(second, second, invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extra, pemOf(second, invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err = Collect(t.Context(), nil)
	if err != nil {
		t.Fatalf("Collect() after overwriting sources error = %v", err)
	}
	if runtime.GOOS == "linux" {
		if !sameDER(roots, [][]byte{second}) {
			t.Fatalf("Collect() after overwriting the sources = %d roots; want [second]", len(roots))
		}
	} else {
		if hasRoot(roots, first) || !hasRoot(roots, second) || hasRoot(roots, invalid) || len(dedupe(roots)) != len(roots) {
			t.Fatalf("Collect() after overwriting sources = %d roots (%d distinct); want second without first, invalid, or duplicates", len(roots), len(dedupe(roots)))
		}
	}
}

func TestRootCollectorRejectsMismatchedFingerprintCacheEntry(t *testing.T) {
	cached := makeRoot(t, "cached")
	other := makeRoot(t, "other")
	invalid := []byte("not a certificate")

	// Seed an unselected cache entry under invalid's fingerprint with valid DER.
	invalidFP := fingerprintOf(invalid)
	c := rootCollector{
		seen: map[fingerprint]collectedFingerprint{
			invalidFP: {validatedDER: cached, selfSigned: true, selected: false},
		},
	}
	c.addDER(invalid)
	if len(c.roots) != 0 {
		t.Fatalf("addDER accepted invalid DER colliding with cached fingerprint: got %d roots", len(c.roots))
	}
	if c.seen[invalidFP].selected || !bytes.Equal(c.seen[invalidFP].validatedDER, cached) {
		t.Fatal("addDER mutated cached entry on invalid DER mismatch")
	}

	// Seed an unselected cache entry under other's fingerprint with cached DER.
	otherFP := fingerprintOf(other)
	c2 := rootCollector{
		seen: map[fingerprint]collectedFingerprint{
			otherFP: {validatedDER: cached, selfSigned: true, selected: false},
		},
	}
	c2.addDER(other)
	if !sameDER(c2.roots, [][]byte{other}) {
		t.Fatalf("addDER with valid colliding DER = %d roots; want [other]", len(c2.roots))
	}
	if !c2.seen[otherFP].selected || !bytes.Equal(c2.seen[otherFP].validatedDER, cached) {
		t.Fatal("addDER overwrote existing validatedDER or failed to mark entry selected")
	}
}
