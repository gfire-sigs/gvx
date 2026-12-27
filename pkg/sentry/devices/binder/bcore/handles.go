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

package bcore

import "container/heap"

// handleSet hands out the handles of one process. Each handle is a number
// above 0. Handle 0 belongs to the context manager and is not in the set.
type handleSet struct {
	next uint32     // the highest number that was ever taken
	free handleHeap // numbers that were taken and put back
}

// handleHeap is a min-heap of free handles. It implements heap.Interface.
type handleHeap []uint32

// Len returns the number of free handles.
func (h handleHeap) Len() int { return len(h) }

// Less reports whether handle i is lower than handle j.
func (h handleHeap) Less(i, j int) bool { return h[i] < h[j] }

// Swap exchanges handles i and j.
func (h handleHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

// Push appends the handle x to the heap.
func (h *handleHeap) Push(x any) { *h = append(*h, x.(uint32)) }

// Pop removes the last handle of the heap and returns it.
func (h *handleHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

// take returns the lowest free handle above 0. It takes a put-back handle
// first. Otherwise it takes the next number that was never used.
func (s *handleSet) take() uint32 {
	if len(s.free) > 0 {
		return heap.Pop(&s.free).(uint32)
	}
	s.next++
	return s.next
}

// put gives the handle h back, so that take can return it again. The caller
// never puts handle 0.
func (s *handleSet) put(h uint32) {
	heap.Push(&s.free, h)
}
