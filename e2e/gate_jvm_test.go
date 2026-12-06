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

//go:build darwin || windows || linux

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// jvmProgram makes HotSpot compile a hot loop with C2, run eight threads that
// share a map and allocate, collect garbage, run a parallel stream, and verify
// that sub-second Thread.sleep and timed Object.wait calls advance smoothly
// without spinning (catching frozen guest vDSO clocks such as issue #355). The
// source launcher compiles the file in the guest first, so javac runs too.
const jvmProgram = `import java.lang.management.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.stream.*;

public class Hello {
    static long primes(int n) {
        long count = 0;
        outer:
        for (int i = 2; i < n; i++) {
            for (int j = 2; (long) j * j <= i; j++) {
                if (i % j == 0) continue outer;
            }
            count++;
        }
        return count;
    }

    static void verifyTimers() throws Exception {
        ThreadMXBean tmx = ManagementFactory.getThreadMXBean();
        if (!tmx.isThreadCpuTimeSupported() || !tmx.isCurrentThreadCpuTimeSupported()) {
            throw new AssertionError("ThreadMXBean thread CPU time is not supported");
        }
        if (!tmx.isThreadCpuTimeEnabled()) {
            tmx.setThreadCpuTimeEnabled(true);
        }

        double totalSleepWallMs = 0.0;
        double totalSleepCpuMs = 0.0;
        for (int i = 0; i < 5; i++) {
            long t0 = System.nanoTime();
            long c0 = tmx.getCurrentThreadCpuTime();
            Thread.sleep(100);
            double wallMs = (System.nanoTime() - t0) / 1e6;
            double cpuMs = (tmx.getCurrentThreadCpuTime() - c0) / 1e6;
            if (wallMs < 80.0 || wallMs > 800.0 || cpuMs < 0.0 || cpuMs > 150.0) {
                throw new AssertionError(String.format(
                    "Thread.sleep(100) iter %d anomaly: wall=%.1fms cpu=%.1fms",
                    i, wallMs, cpuMs));
            }
            totalSleepWallMs += wallMs;
            totalSleepCpuMs += cpuMs;
        }
        if (totalSleepWallMs < 450.0 || totalSleepWallMs > 2000.0 || totalSleepCpuMs > 250.0) {
            throw new AssertionError(String.format(
                "Thread.sleep(100) x5 total anomaly: wall=%.1fms cpu=%.1fms",
                totalSleepWallMs, totalSleepCpuMs));
        }

        final int workers = 4;
        CountDownLatch ready = new CountDownLatch(workers);
        AtomicLong waitIters = new AtomicLong();
        Thread[] waiters = new Thread[workers];
        double waitWallMs;
        double waitCpuMs = 0.0;
        long iters;
        try {
            for (int i = 0; i < workers; i++) {
                waiters[i] = new Thread(() -> {
                    Object lock = new Object();
                    synchronized (lock) {
                        ready.countDown();
                        while (!Thread.currentThread().isInterrupted()) {
                            try {
                                lock.wait(50);
                                waitIters.incrementAndGet();
                            } catch (InterruptedException e) {
                                return;
                            }
                        }
                    }
                }, "timer-waiter-" + i);
                waiters[i].setDaemon(true);
                waiters[i].start();
            }
            if (!ready.await(5, TimeUnit.SECONDS)) {
                throw new AssertionError("timer waiter threads failed to start");
            }
            waitIters.set(0);
            long waitStart = System.nanoTime();
            Thread.sleep(2000);
            waitWallMs = (System.nanoTime() - waitStart) / 1e6;
            iters = waitIters.get();
            for (Thread w : waiters) {
                long ns = tmx.getThreadCpuTime(w.threadId());
                if (ns < 0) {
                    throw new AssertionError("missing thread CPU time for " + w.getName());
                }
                waitCpuMs += ns / 1e6;
            }
        } finally {
            for (Thread w : waiters) {
                if (w != null) {
                    w.interrupt();
                }
            }
        }
        for (Thread w : waiters) {
            w.join(5000);
            if (w.isAlive()) {
                throw new AssertionError("timer waiter did not exit: " + w.getName());
            }
        }
        if (waitWallMs < 1600.0 || waitWallMs > 5000.0 || iters < workers * 10 || iters > workers * 250 || waitCpuMs > waitWallMs * 0.5) {
            throw new AssertionError(String.format(
                "Object.wait(50) x4 anomaly: wall=%.1fms waiter_cpu=%.1fms iters=%d",
                waitWallMs, waitCpuMs, iters));
        }
        System.out.printf("timers=ok sleep_ms=%.1f sleep_cpu_ms=%.1f wait_wall_ms=%.1f wait_cpu_ms=%.1f wait_iters=%d%n",
            totalSleepWallMs, totalSleepCpuMs, waitWallMs, waitCpuMs, iters);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("primes=" + primes(300000));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        ConcurrentHashMap<Integer, Integer> map = new ConcurrentHashMap<>();
        Future<?>[] fs = new Future<?>[8];
        for (int t = 0; t < 8; t++) {
            final int base = t * 100000;
            fs[t] = pool.submit(() -> {
                for (int i = 0; i < 100000; i++) {
                    map.merge((base + i) % 5000, 1, Integer::sum);
                    if (i % 10000 == 0) {
                        byte[] junk = new byte[1 << 20];
                        junk[i % junk.length] = 1;
                    }
                }
            });
        }
        for (Future<?> f : fs) f.get();
        pool.shutdown();
        System.gc();
        long total = map.values().stream().mapToLong(Integer::longValue).sum();
        System.out.println("map=" + map.size() + " total=" + total);
        System.out.println("stream=" + IntStream.range(0, 1000).parallel().map(x -> x * x).sum());
        verifyTimers();
    }
}
`

// jvmScript runs the program twice: with the default safepoint protocol, and
// with -XX:+UseSystemMemoryBarrier, which makes HotSpot serialize its threads
// with membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED).
const jvmScript = `set -e
cd /workspace
java -version 2>&1
echo "== default"
java Hello.java
echo "== membarrier"
java -XX:+UnlockExperimentalVMOptions -XX:+UseSystemMemoryBarrier -Xlog:os=info Hello.java 2>&1
`

// TestE2EGateJVM runs the Temurin 21 JDK on every backend. HotSpot uses
// signals, guard pages, JIT code that it patches, safepoints, and membarrier,
// so the gate covers engine paths that Node does not reach.
func TestE2EGateJVM(t *testing.T) {
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			requireRegistry(t)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Hello.java"), []byte(jvmProgram), 0o644); err != nil {
				t.Fatal(err)
			}
			out := mustRunGuest(t, guestSpec{
				plat:      b.plat,
				image:     "eclipse-temurin:21-jdk-alpine",
				argv:      []string{"sh", "-c", jvmScript},
				workspace: dir,
				timeout:   20 * time.Minute,
			})
			requireContains(t, "java output", out,
				`openjdk version "21.`,
				"== default\nprimes=25997\nmap=5000 total=800000\nstream=332833500\n",
				"Using MEMBARRIER PRIVATE_EXPEDITED",
			)
			if got := strings.Count(out, "primes=25997\n"); got != 2 {
				t.Errorf("program results = %d, want 2; full text:\n%s", got, out)
			}
			if got := strings.Count(out, "timers=ok "); got != 2 {
				t.Errorf("timer checks passed = %d, want 2; full text:\n%s", got, out)
			}
		})
	}
}
