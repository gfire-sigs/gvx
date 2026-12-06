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

//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// vvarParamPageSize and field offsets match the fixed gVisor VDSO parameter
// page ABI (pkg/sentry/kernel/vdso.go and vdso/vdso_time.cc).
const (
	vvarParamPageSize = 0x1000

	vvarOffSeq       = 0x00
	vvarOffMonoReady = 0x08
	vvarOffMonoFreq  = 0x20
	vvarOffRealReady = 0x28
	vvarOffRealFreq  = 0x40
	vvarSnapshotSize = 0x48

	linuxClockRealtime  = 0
	linuxClockMonotonic = 1
)

type vvarSnapshot struct {
	seq       uint64
	monoReady uint64
	monoFreq  uint64
	realReady uint64
	realFreq  uint64
}

func rawClockGettimeNS(clockID uintptr) (int64, error) {
	var ts syscall.Timespec
	if _, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockID, uintptr(unsafe.Pointer(&ts)), 0); errno != 0 {
		return 0, errno
	}
	return ts.Sec*int64(time.Second) + ts.Nsec, nil
}

func readVVAR() (vvarSnapshot, error) {
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		return vvarSnapshot{}, err
	}
	defer f.Close()

	var start, end uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[len(fields)-1] != "[vvar]" {
			continue
		}
		loStr, hiStr, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		lo, err1 := strconv.ParseUint(loStr, 16, 64)
		hi, err2 := strconv.ParseUint(hiStr, 16, 64)
		if err1 != nil || err2 != nil || hi < lo+vvarParamPageSize {
			continue
		}
		start = lo
		end = hi
		break
	}
	if err := sc.Err(); err != nil {
		return vvarSnapshot{}, err
	}
	if start == 0 {
		return vvarSnapshot{}, fmt.Errorf("[vvar] mapping not found")
	}

	memFile, err := os.Open("/proc/self/mem")
	if err != nil {
		return vvarSnapshot{}, err
	}
	defer memFile.Close()

	// Parameters sit vvarParamPageSize bytes before the end of [vvar]
	// (see loader.VDSO.ParamsFileRange).
	base := int64(end - vvarParamPageSize)
	var buf1, buf2 [vvarSnapshotSize]byte
	for range 100 {
		if _, err := memFile.ReadAt(buf1[:], base); err != nil {
			return vvarSnapshot{}, fmt.Errorf("read /proc/self/mem at %#x: %w", base, err)
		}
		seq1 := binary.LittleEndian.Uint64(buf1[vvarOffSeq : vvarOffSeq+8])
		if seq1&1 != 0 {
			continue
		}
		if _, err := memFile.ReadAt(buf2[:8], base); err != nil {
			return vvarSnapshot{}, fmt.Errorf("re-read seq at %#x: %w", base, err)
		}
		seq2 := binary.LittleEndian.Uint64(buf2[:8])
		if seq1 == seq2 {
			return vvarSnapshot{
				seq:       seq1,
				monoReady: binary.LittleEndian.Uint64(buf1[vvarOffMonoReady : vvarOffMonoReady+8]),
				monoFreq:  binary.LittleEndian.Uint64(buf1[vvarOffMonoFreq : vvarOffMonoFreq+8]),
				realReady: binary.LittleEndian.Uint64(buf1[vvarOffRealReady : vvarOffRealReady+8]),
				realFreq:  binary.LittleEndian.Uint64(buf1[vvarOffRealFreq : vvarOffRealFreq+8]),
			}, nil
		}
	}
	return vvarSnapshot{}, fmt.Errorf("vvar sequence counter stayed unstable")
}

// verifyVDSOMatchesSyscall compares Go time.Now() (which uses VDSO
// clock_gettime for both CLOCK_REALTIME and CLOCK_MONOTONIC) against raw
// SYS_CLOCK_GETTIME syscalls across a short sleep.
func verifyVDSOMatchesSyscall(label string) error {
	const maxDrift = 100 * time.Millisecond

	rawRealBefore, err := rawClockGettimeNS(linuxClockRealtime)
	if err != nil {
		return fmt.Errorf("%s: raw CLOCK_REALTIME before: %w", label, err)
	}
	rawMonoBefore, err := rawClockGettimeNS(linuxClockMonotonic)
	if err != nil {
		return fmt.Errorf("%s: raw CLOCK_MONOTONIC before: %w", label, err)
	}
	tBefore := time.Now()

	// Check CLOCK_REALTIME agreement between VDSO and raw syscall.
	realDiff := time.Duration(tBefore.UnixNano() - rawRealBefore)
	if realDiff < -maxDrift || realDiff > maxDrift {
		return fmt.Errorf("%s: CLOCK_REALTIME drift %v exceeds %v", label, realDiff, maxDrift)
	}

	time.Sleep(40 * time.Millisecond)

	tAfter := time.Now()
	rawMonoAfter, err := rawClockGettimeNS(linuxClockMonotonic)
	if err != nil {
		return fmt.Errorf("%s: raw CLOCK_MONOTONIC after: %w", label, err)
	}
	rawRealAfter, err := rawClockGettimeNS(linuxClockRealtime)
	if err != nil {
		return fmt.Errorf("%s: raw CLOCK_REALTIME after: %w", label, err)
	}

	vdsoMonoDelta := tAfter.Sub(tBefore)
	rawMonoDelta := time.Duration(rawMonoAfter - rawMonoBefore)
	monoDiff := vdsoMonoDelta - rawMonoDelta
	if monoDiff < -maxDrift || monoDiff > maxDrift {
		return fmt.Errorf("%s: CLOCK_MONOTONIC delta mismatch: vdso=%v raw=%v (diff=%v)",
			label, vdsoMonoDelta, rawMonoDelta, monoDiff)
	}

	realAfterDiff := time.Duration(tAfter.UnixNano() - rawRealAfter)
	if realAfterDiff < -maxDrift || realAfterDiff > maxDrift {
		return fmt.Errorf("%s: CLOCK_REALTIME after drift %v exceeds %v", label, realAfterDiff, maxDrift)
	}
	return nil
}

func runVDSOCheck(span bool) bool {
	boot, err := readVVAR()
	if err != nil {
		fmt.Println("FAIL vdso-vvar-boot:", err)
		return false
	}
	fmt.Printf("VVAR_BOOT seq=%d mono_ready=%d real_ready=%d mono_freq=%d real_freq=%d\n",
		boot.seq, boot.monoReady, boot.realReady, boot.monoFreq, boot.realFreq)

	if err := verifyVDSOMatchesSyscall("boot"); err != nil {
		fmt.Println("FAIL vdso-accuracy:", err)
		return false
	}

	// Verify monotonic advancement across short raw nanosleep intervals. Unlike
	// time.Sleep, syscall.Nanosleep bypasses Go's vDSO-backed timer loop, so a
	// frozen VDSO clock (such as BaseCycles ahead of guest CNTVCT_EL0) reports
	// 0 ms VDSO elapsed while raw SYS_CLOCK_GETTIME advances by ~80 ms.
	const nanosleepSteps = 3
	for step := range nanosleepSteps {
		rawMono0Lo, err := rawClockGettimeNS(linuxClockMonotonic)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw mono before-lo:", err)
			return false
		}
		rawReal0Lo, err := rawClockGettimeNS(linuxClockRealtime)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw real before-lo:", err)
			return false
		}
		vdso0 := time.Now()
		rawMono0Hi, err := rawClockGettimeNS(linuxClockMonotonic)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw mono before-hi:", err)
			return false
		}
		rawReal0Hi, err := rawClockGettimeNS(linuxClockRealtime)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw real before-hi:", err)
			return false
		}

		req := syscall.Timespec{Nsec: int64(80 * time.Millisecond)}
		for {
			var rem syscall.Timespec
			if err := syscall.Nanosleep(&req, &rem); err == syscall.EINTR {
				req = rem
				continue
			} else if err != nil {
				fmt.Println("FAIL vdso-nanosleep-advance: nanosleep:", err)
				return false
			}
			break
		}

		rawMono1Lo, err := rawClockGettimeNS(linuxClockMonotonic)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw mono after-lo:", err)
			return false
		}
		rawReal1Lo, err := rawClockGettimeNS(linuxClockRealtime)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw real after-lo:", err)
			return false
		}
		vdso1 := time.Now()
		rawMono1Hi, err := rawClockGettimeNS(linuxClockMonotonic)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw mono after-hi:", err)
			return false
		}
		rawReal1Hi, err := rawClockGettimeNS(linuxClockRealtime)
		if err != nil {
			fmt.Println("FAIL vdso-nanosleep-advance: raw real after-hi:", err)
			return false
		}

		vdsoMonoDt := vdso1.Sub(vdso0)
		rawMonoMin := time.Duration(rawMono1Lo - rawMono0Hi)
		rawMonoMax := time.Duration(rawMono1Hi - rawMono0Lo)
		vdsoRealDt := time.Duration(vdso1.UnixNano() - vdso0.UnixNano())
		rawRealMin := time.Duration(rawReal1Lo - rawReal0Hi)
		rawRealMax := time.Duration(rawReal1Hi - rawReal0Lo)
		// Require VDSO monotonic and realtime to advance meaningfully inside
		// the 1 s update interval and remain within 100 ms of the bracketed
		// raw syscall interval across slow CI VM scheduling jitter.
		const (
			minAdvance   = 20 * time.Millisecond
			bracketSlack = 100 * time.Millisecond
		)
		if vdsoMonoDt < minAdvance || vdsoMonoDt < rawMonoMin-bracketSlack || vdsoMonoDt > rawMonoMax+bracketSlack {
			fmt.Printf("FAIL vdso-nanosleep-advance: step %d mono vdso=%v raw=[%v, %v]\n",
				step, vdsoMonoDt, rawMonoMin, rawMonoMax)
			return false
		}
		if vdsoRealDt < minAdvance || vdsoRealDt < rawRealMin-bracketSlack || vdsoRealDt > rawRealMax+bracketSlack {
			fmt.Printf("FAIL vdso-nanosleep-advance: step %d real vdso=%v raw=[%v, %v]\n",
				step, vdsoRealDt, rawRealMin, rawRealMax)
			return false
		}
	}
	fmt.Println("PASS vdso-nanosleep-advance")

	// Verify monotonic advancement across short intervals (catches frozen or
	// wildly fast VDSO clocks).
	prev := time.Now()
	for step := range 3 {
		time.Sleep(40 * time.Millisecond)
		cur := time.Now()
		dt := cur.Sub(prev)
		if dt < 10*time.Millisecond || dt > 500*time.Millisecond {
			fmt.Printf("FAIL vdso-advance: step %d elapsed %v, want [10ms, 500ms]\n", step, dt)
			return false
		}
		prev = cur
	}
	fmt.Println("PASS vdso-advance")

	// Measure time.Now() throughput.
	const calls = 20000
	t0 := time.Now()
	var acc int64
	for range calls {
		acc += time.Now().UnixNano()
	}
	dtCalls := time.Since(t0)
	fmt.Printf("TIME_NOW_NS=%d ACC=%d\n", dtCalls.Nanoseconds()/calls, acc&1)

	if span {
		// Cross the 1 s ApproxUpdateInterval boundary using raw
		// SYS_CLOCK_GETTIME(CLOCK_MONOTONIC) as the independent wall-interval
		// oracle while verifying strict VDSO monotonicity.
		rawStart, err := rawClockGettimeNS(linuxClockMonotonic)
		if err != nil {
			fmt.Println("FAIL vdso-raw-start:", err)
			return false
		}
		rawDeadline := rawStart + (1200 * time.Millisecond).Nanoseconds()
		last := time.Now()
		for {
			rawNow, err := rawClockGettimeNS(linuxClockMonotonic)
			if err != nil {
				fmt.Println("FAIL vdso-raw-loop:", err)
				return false
			}
			if rawNow >= rawDeadline {
				break
			}
			time.Sleep(20 * time.Millisecond)
			cur := time.Now()
			if cur.Sub(last) < 0 {
				fmt.Printf("FAIL vdso-monotonic: jumped backwards by %v\n", cur.Sub(last))
				return false
			}
			last = cur
		}
		if err := verifyVDSOMatchesSyscall("after"); err != nil {
			fmt.Println("FAIL vdso-accuracy-after:", err)
			return false
		}
		after, err := readVVAR()
		if err != nil {
			fmt.Println("FAIL vdso-vvar-after:", err)
			return false
		}
		fmt.Printf("VVAR_AFTER seq=%d mono_ready=%d real_ready=%d mono_freq=%d real_freq=%d\n",
			after.seq, after.monoReady, after.realReady, after.monoFreq, after.realFreq)
		fmt.Println("PASS vdso-monotonic")
	}

	return true
}

func runVDSOCheckpointRestore() bool {
	fmt.Println("READY:vdso-cr")
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		fmt.Println("FAIL vdso-cr: stdin closed before RESUME")
		return false
	}
	return runVDSOCheck(true)
}
