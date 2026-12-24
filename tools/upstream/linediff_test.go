package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestDiffLineStatsBasicCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		rel      string
		upstream string
		repo     string
		want     lineDiffStats
	}{
		{
			name:     "identical",
			rel:      "pkg/a/a.go",
			upstream: "package a\n\nfunc F() {}\n",
			repo:     "package a\n\nfunc F() {}\n",
			want:     lineDiffStats{},
		},
		{
			name:     "empty inputs",
			rel:      "pkg/a/a.go",
			upstream: "",
			repo:     "",
			want:     lineDiffStats{},
		},
		{
			name:     "trailing newline only differs",
			rel:      "pkg/a/a.go",
			upstream: "package a\n",
			repo:     "package a",
			want:     lineDiffStats{},
		},
		{
			name:     "pure insert",
			rel:      "pkg/a/a.go",
			upstream: "a\nc\n",
			repo:     "a\nb1\nb2\nc\n",
			want:     lineDiffStats{Added: 2, Deleted: 0, Changed: 2},
		},
		{
			name:     "pure delete",
			rel:      "pkg/a/a.go",
			upstream: "a\nb1\nb2\nc\n",
			repo:     "a\nc\n",
			want:     lineDiffStats{Added: 0, Deleted: 2, Changed: 2},
		},
		{
			name:     "one line substitution counts as one changed line",
			rel:      "pkg/a/a.go",
			upstream: "a\nold\nc\n",
			repo:     "a\nnew\nc\n",
			want:     lineDiffStats{Added: 1, Deleted: 1, Changed: 1},
		},
		{
			name:     "asymmetric substitution charges max per hunk",
			rel:      "pkg/a/a.go",
			upstream: "a\nold1\nold2\nc\n",
			repo:     "a\nnew1\nnew2\nnew3\nc\n",
			want:     lineDiffStats{Added: 3, Deleted: 2, Changed: 3},
		},
		{
			name:     "two separate hunks",
			rel:      "pkg/a/a.go",
			upstream: "1\n2\n3\n4\n5\n",
			repo:     "1\nX\n3\nY1\nY2\n5\n",
			want:     lineDiffStats{Added: 3, Deleted: 2, Changed: 3},
		},
		{
			name:     "separated delete and insert hunks charge both hunks",
			rel:      "pkg/a/a.go",
			upstream: "1\n2\n3\n5\n",
			repo:     "1\n3\n4\n5\n",
			want:     lineDiffStats{Added: 1, Deleted: 1, Changed: 2},
		},
		{
			name:     "separated delete-heavy and insert-heavy hunks exceed max of totals",
			rel:      "pkg/a/a.go",
			upstream: "top\nd1\nd2\nmid\nbottom\n",
			repo:     "top\nmid\ni1\ni2\ni3\nbottom\n",
			want:     lineDiffStats{Added: 3, Deleted: 2, Changed: 5},
		},
		{
			name:     "multi-line substitution with no common prefix or suffix merges across empty snake",
			rel:      "pkg/a/a.go",
			upstream: "a1\na2\n",
			repo:     "b1\nb2\n",
			want:     lineDiffStats{Added: 2, Deleted: 2, Changed: 2},
		},
		{
			name:     "empty upstream to one line",
			rel:      "pkg/a/a.go",
			upstream: "",
			repo:     "a\n",
			want:     lineDiffStats{Added: 1, Deleted: 0, Changed: 1},
		},
		{
			name:     "one line to empty repo",
			rel:      "pkg/a/a.go",
			upstream: "a\n",
			repo:     "",
			want:     lineDiffStats{Added: 0, Deleted: 1, Changed: 1},
		},
		{
			name:     "empty upstream to single blank line",
			rel:      "pkg/a/a.go",
			upstream: "",
			repo:     "\n",
			want:     lineDiffStats{Added: 1, Deleted: 0, Changed: 1},
		},
		{
			name:     "single line substitution with no context",
			rel:      "pkg/a/a.go",
			upstream: "a\n",
			repo:     "b\n",
			want:     lineDiffStats{Added: 1, Deleted: 1, Changed: 1},
		},
		{
			name:     "legacy plus build stripped before diff",
			rel:      "pkg/a/a.go",
			upstream: "//go:build linux\n// +build linux\n\npackage a\n",
			repo:     "//go:build linux\n\npackage a\n",
			want:     lineDiffStats{},
		},
		{
			name:     "generated go file ignores gofmt whitespace",
			rel:      "pkg/a/a_state_autogen.go",
			upstream: "package a\nfunc  g( ) {\n}\n",
			repo:     "package a\n\nfunc g() {\n}\n",
			want:     lineDiffStats{},
		},
		{
			name:     "generated go file with gofmt drift and one code edit charges one line",
			rel:      "pkg/a/a_state_autogen.go",
			upstream: "package a\nfunc  g( ) {\n\tprintln(1)\n}\n",
			repo:     "package a\n\nfunc g() {\n\tprintln(2)\n}\n",
			want:     lineDiffStats{Added: 1, Deleted: 1, Changed: 1},
		},
		{
			name:     "hand-written go file is not gofmt normalized",
			rel:      "pkg/a/a.go",
			upstream: "package a\nfunc  g( ) {}\n",
			repo:     "package a\nfunc g() {}\n",
			want:     lineDiffStats{Added: 1, Deleted: 1, Changed: 1},
		},
		{
			name:     "generated go file with invalid syntax falls back safely",
			rel:      "pkg/a/a_state_autogen.go",
			upstream: "package a\nfunc (\n",
			repo:     "package a\nfunc (\n// edit\n",
			want:     lineDiffStats{Added: 1, Deleted: 0, Changed: 1},
		},
		{
			name:     "generated assembly file is not passed to format.Source",
			rel:      "pkg/a/a_autogen.s",
			upstream: "TEXT ·F(SB),$0\n\tRET\n",
			repo:     "TEXT ·F(SB),$0\n\tNOP\n\tRET\n",
			want:     lineDiffStats{Added: 1, Deleted: 0, Changed: 1},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := diffLineStats(tc.rel, []byte(tc.upstream), []byte(tc.repo))
			if got != tc.want {
				t.Fatalf("diffLineStats = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// oracleEditDistance computes exact LCS length in O(N*M) to verify that
// diffLineSlices produces a true shortest edit script (Added + Deleted == N+M-2*LCS).
func oracleLCS(a, b []string) int {
	n, m := len(a), len(b)
	dp := make([]int, m+1)
	for i := 1; i <= n; i++ {
		prev := 0
		for j := 1; j <= m; j++ {
			cur := dp[j]
			if a[i-1] == b[j-1] {
				dp[j] = prev + 1
			} else if dp[j-1] > dp[j] {
				dp[j] = dp[j-1]
			}
			prev = cur
		}
	}
	return dp[m]
}

func TestDiffLineSlicesMatchesShortestEditDistance(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewPCG(42, 99))
	alphabet := []string{"a", "b", "c", "d", "e"}
	for trial := range 200 {
		n := rng.IntN(25)
		m := rng.IntN(25)
		a := make([]string, n)
		b := make([]string, m)
		for i := range a {
			a[i] = alphabet[rng.IntN(len(alphabet))]
		}
		for i := range b {
			b[i] = alphabet[rng.IntN(len(alphabet))]
		}
		got := diffLineSlices(a, b)
		lcs := oracleLCS(a, b)
		wantAdded := m - lcs
		wantDeleted := n - lcs
		if got.Added != wantAdded || got.Deleted != wantDeleted {
			t.Fatalf("trial %d: got (+%d/-%d), want (+%d/-%d)\na=%v\nb=%v",
				trial, got.Added, got.Deleted, wantAdded, wantDeleted, a, b)
		}
		if got.Changed < max(got.Added, got.Deleted) || got.Changed > got.Added+got.Deleted {
			t.Fatalf("trial %d: changed=%d out of bounds [%d, %d]",
				trial, got.Changed, max(got.Added, got.Deleted), got.Added+got.Deleted)
		}
	}
}

func TestDiffLineStatsLargeDisjointFallbackBounded(t *testing.T) {
	t.Parallel()

	const n = 5000
	var up, rp strings.Builder
	up.WriteString("package big\n")
	rp.WriteString("package big\n")
	for i := range n {
		fmt.Fprintf(&up, "var up%d = %d\n", i, i)
		fmt.Fprintf(&rp, "var rp%d = %d\n", i, i)
	}
	up.WriteString("// footer\n")
	rp.WriteString("// footer\n")

	got := diffLineStats("pkg/big/big.go", []byte(up.String()), []byte(rp.String()))
	want := lineDiffStats{Added: n, Deleted: n, Changed: n}
	if got != want {
		t.Fatalf("large disjoint diff = %+v, want %+v", got, want)
	}
}

func TestDiffLineStatsLargeFileSmallBoundaryEdits(t *testing.T) {
	t.Parallel()

	const n = 5000
	var up, rp strings.Builder
	up.WriteString("// head-up\n")
	rp.WriteString("// head-rp\n")
	for i := range n {
		fmt.Fprintf(&up, "var shared%d = %d\n", i, i)
		fmt.Fprintf(&rp, "var shared%d = %d\n", i, i)
	}
	up.WriteString("// tail-up\n")
	rp.WriteString("// tail-rp\n")

	got := diffLineStats("pkg/big/boundary.go", []byte(up.String()), []byte(rp.String()))
	want := lineDiffStats{Added: 2, Deleted: 2, Changed: 2}
	if got != want {
		t.Fatalf("large boundary diff = %+v, want %+v", got, want)
	}
}
