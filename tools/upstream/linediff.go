package main

import (
	"bytes"
	"go/format"
	"strings"
)

// maxDiffDistance bounds the Myers edit-distance search per file so an
// adversarial or massive disjoint diff cannot consume unbounded CPU time.
// Real Tier 3 seams change at most a few hundred lines.
const maxDiffDistance = 4096

// lineDiffStats reports line-level edits between an upstream file and the
// repository copy.
type lineDiffStats struct {
	Added   int
	Deleted int
	// Changed sums max(hunkAdded, hunkDeleted) across contiguous edit hunks so
	// modifying one line counts as 1 changed line rather than 2.
	Changed int
}

// diffLineStats compares module-rewritten upstream bytes with repository bytes
// and returns line-level edit statistics. Legacy // +build lines are stripped
// from both sides, and generated Go files are gofmt-normalized when possible so
// formatting-only drift in generated code does not inflate the code budget.
func diffLineStats(relSlash string, upstream, repo []byte) lineDiffStats {
	up := normalizeForLineDiff(relSlash, upstream)
	rp := normalizeForLineDiff(relSlash, repo)
	if bytes.Equal(up, rp) {
		return lineDiffStats{}
	}
	return diffLineSlices(splitLines(up), splitLines(rp))
}

func normalizeForLineDiff(relSlash string, src []byte) []byte {
	out := dropPlusBuild(src)
	if isGeneratedUpstreamFile(relSlash) && strings.HasSuffix(relSlash, ".go") {
		if formatted, err := format.Source(out); err == nil {
			return formatted
		}
	}
	return out
}

// splitLines splits src into lines matching countLines semantics: an empty
// input returns nil, at most one trailing newline is stripped, and internal
// empty lines are preserved.
func splitLines(src []byte) []string {
	if len(src) == 0 {
		return nil
	}
	if src[len(src)-1] == '\n' {
		src = src[:len(src)-1]
	}
	return strings.Split(string(src), "\n")
}

// hunkAccum merges adjacent insert/delete edits into contiguous hunks so a
// substitution is charged max(del, add) rather than del + add.
type hunkAccum struct {
	added   int
	deleted int
	changed int
	curDel  int
	curAdd  int
}

func (h *hunkAccum) addEqual() {
	if h.curDel > 0 || h.curAdd > 0 {
		h.changed += max(h.curDel, h.curAdd)
		h.curDel = 0
		h.curAdd = 0
	}
}

func (h *hunkAccum) addEdit(del, add int) {
	h.deleted += del
	h.added += add
	h.curDel += del
	h.curAdd += add
}

func (h *hunkAccum) finish() lineDiffStats {
	h.addEqual()
	return lineDiffStats{
		Added:   h.added,
		Deleted: h.deleted,
		Changed: h.changed,
	}
}

func diffLineSlices(a, b []string) lineDiffStats {
	var h hunkAccum
	diffRecursive(a, b, &h)
	return h.finish()
}

func diffRecursive(a, b []string, h *hunkAccum) {
	if prefix := commonPrefixLen(a, b); prefix > 0 {
		h.addEqual()
		a = a[prefix:]
		b = b[prefix:]
	}
	suffix := commonSuffixLen(a, b)
	if suffix > 0 {
		a = a[:len(a)-suffix]
		b = b[:len(b)-suffix]
		defer h.addEqual()
	}

	if len(a) == 0 || len(b) == 0 {
		if len(a) > 0 || len(b) > 0 {
			h.addEdit(len(a), len(b))
		}
		return
	}

	sn, ok := findMiddleSnake(a, b)
	if !ok || !sn.splits(len(a), len(b)) {
		h.addEdit(len(a), len(b))
		return
	}

	diffRecursive(a[:sn.x], b[:sn.y], h)
	if sn.u > sn.x {
		h.addEqual()
	}
	diffRecursive(a[sn.u:], b[sn.v:], h)
}

func commonPrefixLen(a, b []string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func commonSuffixLen(a, b []string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[len(a)-1-i] == b[len(b)-1-i] {
		i++
	}
	return i
}

type middleSnake struct {
	x, y int
	u, v int
}

func (s middleSnake) splits(n, m int) bool {
	if s.x == 0 && s.y == 0 && s.u == 0 && s.v == 0 {
		return false
	}
	return s.x != n || s.y != m
}

type myersSearch struct {
	a, b  []string
	vf    []int
	vb    []int
	off   int
	delta int
	odd   bool
}

// findMiddleSnake implements the linear-space Myers (1986) bidirectional
// shortest edit script search bounded by maxDiffDistance. It returns the middle
// snake [x,u) in a matching [y,v) in b, or ok=false when the edit distance
// exceeds maxDiffDistance.
func findMiddleSnake(a, b []string) (middleSnake, bool) {
	n, m := len(a), len(b)
	maxStep := min((n+m+1)/2, maxDiffDistance/2)
	off := maxStep + 1
	size := 2*maxStep + 3
	ms := myersSearch{
		a:     a,
		b:     b,
		vf:    make([]int, size),
		vb:    make([]int, size),
		off:   off,
		delta: n - m,
		odd:   ((n - m) & 1) != 0,
	}
	ms.vb[off+1] = n + 1

	for d := 0; d <= maxStep; d++ {
		if sn, found := ms.stepForward(d); found {
			return sn, true
		}
		if sn, found := ms.stepBackward(d); found {
			return sn, true
		}
	}
	return middleSnake{}, false
}

func (ms *myersSearch) stepForward(d int) (middleSnake, bool) {
	n, m := len(ms.a), len(ms.b)
	for k := -d; k <= d; k += 2 {
		x := ms.nextForwardX(k, d)
		y := x - k
		startX, startY := x, y
		for x < n && y < m && ms.a[x] == ms.b[y] {
			x++
			y++
		}
		ms.vf[ms.off+k] = x
		if ms.odd {
			c := k - ms.delta
			if c >= -(d-1) && c <= d-1 && x >= ms.vb[ms.off+c] {
				return middleSnake{x: startX, y: startY, u: x, v: y}, true
			}
		}
	}
	return middleSnake{}, false
}

func (ms *myersSearch) nextForwardX(k, d int) int {
	if k == -d || (k != d && ms.vf[ms.off+k-1] < ms.vf[ms.off+k+1]) {
		return ms.vf[ms.off+k+1]
	}
	return ms.vf[ms.off+k-1] + 1
}

func (ms *myersSearch) stepBackward(d int) (middleSnake, bool) {
	for c := -d; c <= d; c += 2 {
		bx := ms.nextBackwardX(c, d)
		by := bx - (c + ms.delta)
		endX, endY := bx, by
		for bx > 0 && by > 0 && ms.a[bx-1] == ms.b[by-1] {
			bx--
			by--
		}
		ms.vb[ms.off+c] = bx
		if !ms.odd {
			k := c + ms.delta
			if k >= -d && k <= d && ms.vf[ms.off+k] >= bx {
				return middleSnake{x: bx, y: by, u: endX, v: endY}, true
			}
		}
	}
	return middleSnake{}, false
}

func (ms *myersSearch) nextBackwardX(c, d int) int {
	if c == -d || (c != d && ms.vb[ms.off+c-1] >= ms.vb[ms.off+c+1]) {
		return ms.vb[ms.off+c+1] - 1
	}
	return ms.vb[ms.off+c-1]
}
