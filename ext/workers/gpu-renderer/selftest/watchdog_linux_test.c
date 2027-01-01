/*
 * Copyright 2026 The gVisor Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * GPU-free Linux memory watchdog test. Compiles against src/watchdog_linux.c
 * and uses real allocations plus fork/exec:
 *
 * 1. A launcher allocates and touches 64 MiB, then execs a child with a
 *    32 MiB watchdog limit. The child must stay alive and sample below the
 *    limit because VmHWM is local to the worker image since exec.
 * 2. A child with a 32 MiB limit allocates and touches 64 MiB. The armed
 *    watchdog must terminate it with GVX_GPU_EXIT_MEMORY_LIMIT.
 * 3. A child whose status fixture is truncated before arming suffers
 *    consecutive sampling failures and must fail closed with
 *    GVX_GPU_EXIT_CONFINE.
 * 4. A child with a low limit and stderr on a full blocking pipe must still
 *    exit with GVX_GPU_EXIT_MEMORY_LIMIT within a bounded wait.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "src/renderer.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TEST_MIB (1024u * 1024u)
#define TEST_LAUNCHER_BYTES (64u * TEST_MIB)
#define TEST_GROWTH_BYTES (64u * TEST_MIB)
#define TEST_WATCHDOG_LIMIT ((uint64_t)32u * TEST_MIB)

static int g_failures;
static unsigned char *volatile g_hold;
static volatile unsigned char g_sink;
static char g_self_path[4096];

static void check(const char *name, bool ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok)
		g_failures++;
}

static void sleep_ms(long ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000,
		.tv_nsec = (ms % 1000) * 1000000L,
	};
	while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
	}
}

static bool parse_u64(const char *s, uint64_t *out)
{
	if (s == NULL || s[0] == '\0') {
		return false;
	}
	uint64_t val = 0;
	for (size_t i = 0; s[i] != '\0'; i++) {
		if (s[i] < '0' || s[i] > '9') {
			return false;
		}
		uint64_t digit = (uint64_t)(s[i] - '0');
		if (val > (UINT64_MAX - digit) / 10u) {
			return false;
		}
		val = val * 10u + digit;
	}
	*out = val;
	return true;
}

static unsigned char *alloc_touch(size_t bytes)
{
	unsigned char *p = malloc(bytes);
	if (p == NULL) {
		return NULL;
	}
	for (size_t i = 0; i < bytes; i += 4096u) {
		p[i] = (unsigned char)((i / 4096u) & 0xffu);
	}
	p[bytes - 1u] = 0xa5u;
	g_hold = p;
	g_sink = p[bytes - 1u];
	return p;
}

static int child_open_status(void)
{
	int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL watchdog-child: open(/proc/self/status): %s\n",
		        strerror(errno));
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		fprintf(stderr, "FAIL watchdog-child: /proc/self/status is not regular\n");
		close(fd);
		return -1;
	}
	watchdog_set_status_fd(fd);
	return fd;
}

static int child_survive(uint64_t limit)
{
	if (child_open_status() < 0) {
		return 10;
	}
	int err = watchdog_start(limit);
	if (err != 0) {
		fprintf(stderr, "FAIL watchdog-child: watchdog_start: %s\n",
		        strerror(err));
		return 11;
	}
	/*
	 * Sample on the main thread before arming the detached watchdog so no
	 * other thread can seek or read the shared status descriptor at the
	 * same time.
	 */
	uint64_t footprint = 0;
	err = watchdog_sample_footprint(&footprint);
	if (err != 0 || footprint == 0 || footprint >= limit) {
		fprintf(stderr,
		        "FAIL watchdog-child: footprint=%llu err=%d limit=%llu\n",
		        (unsigned long long)footprint, err,
		        (unsigned long long)limit);
		return 12;
	}
	watchdog_arm();
	sleep_ms(4L * GVX_GPU_WATCHDOG_PERIOD_MILLIS);
	printf("INFO watchdog-survive footprint=%llu limit=%llu\n",
	       (unsigned long long)footprint,
	       (unsigned long long)limit);
	return 0;
}

static int child_grow(uint64_t limit)
{
	if (child_open_status() < 0) {
		return 20;
	}
	int err = watchdog_start(limit);
	if (err != 0) {
		fprintf(stderr, "FAIL watchdog-child: watchdog_start: %s\n",
		        strerror(err));
		return 21;
	}
	watchdog_arm();
	if (alloc_touch(TEST_GROWTH_BYTES) == NULL) {
		fprintf(stderr, "FAIL watchdog-child: allocation failed\n");
		return 22;
	}
	sleep_ms(4L * GVX_GPU_WATCHDOG_PERIOD_MILLIS);
	fprintf(stderr, "FAIL watchdog-child: growth did not trip watchdog\n");
	return 23;
}

/*
 * A benign isolated fixture: a temporary regular file holds one valid VmHWM
 * line for the initial sample, then is truncated before arming so every
 * armed sample fails deterministically. The child must fail closed instead
 * of running without a memory watchdog.
 */
static int child_fail_closed(uint64_t limit)
{
	char path[] = "/tmp/gvx-watchdog-fixture-XXXXXX";
	int fd = mkstemp(path);
	if (fd < 0) {
		fprintf(stderr, "FAIL watchdog-child: mkstemp: %s\n",
		        strerror(errno));
		return 30;
	}
	(void)unlink(path);
	const char fixture[] = "VmHWM:\t   4096 kB\n";
	size_t fixture_len = sizeof(fixture) - 1u;
	if (write(fd, fixture, fixture_len) != (ssize_t)fixture_len ||
	    lseek(fd, 0, SEEK_SET) != 0) {
		fprintf(stderr, "FAIL watchdog-child: fixture write: %s\n",
		        strerror(errno));
		close(fd);
		return 31;
	}
	watchdog_set_status_fd(fd);
	int err = watchdog_start(limit);
	if (err != 0) {
		fprintf(stderr, "FAIL watchdog-child: watchdog_start: %s\n",
		        strerror(err));
		close(fd);
		return 32;
	}
	if (ftruncate(fd, 0) != 0) {
		fprintf(stderr, "FAIL watchdog-child: ftruncate: %s\n",
		        strerror(errno));
		close(fd);
		return 33;
	}
	watchdog_arm();
	sleep_ms(8L * GVX_GPU_WATCHDOG_PERIOD_MILLIS);
	fprintf(stderr,
	        "FAIL watchdog-child: sampling failures did not fail closed\n");
	return 34;
}

static int child_full_stderr(uint64_t limit)
{
	if (child_open_status() < 0) {
		return 40;
	}
	int err = watchdog_start(limit);
	if (err != 0) {
		return 41;
	}
	watchdog_arm();
	for (;;) {
		pause();
	}
}

static int spawn_full_stderr_child(uint64_t limit)
{
	int pipefd[2];
	if (pipe(pipefd) != 0) {
		fprintf(stderr, "FAIL watchdog-test: pipe: %s\n", strerror(errno));
		return -1;
	}
	int flags = fcntl(pipefd[1], F_GETFL);
	if (flags == -1 || fcntl(pipefd[1], F_SETFL, flags | O_NONBLOCK) == -1) {
		fprintf(stderr, "FAIL watchdog-test: fcntl: %s\n", strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	char buf[4096] = {0};
	while (write(pipefd[1], buf, sizeof(buf)) > 0) {
	}
	if (errno != EAGAIN) {
		fprintf(stderr, "FAIL watchdog-test: fill pipe: %s\n",
		        strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	while (write(pipefd[1], buf, 1) > 0) {
	}
	if (errno != EAGAIN || fcntl(pipefd[1], F_SETFL, flags) == -1) {
		fprintf(stderr, "FAIL watchdog-test: fill blocking pipe: %s\n",
		        strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}

	char limit_arg[32];
	snprintf(limit_arg, sizeof(limit_arg), "%llu",
	         (unsigned long long)limit);
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL watchdog-test: fork: %s\n", strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	if (pid == 0) {
		close(pipefd[0]);
		if (dup2(pipefd[1], STDERR_FILENO) < 0) {
			_exit(127);
		}
		close(pipefd[1]);
		char *args[] = {g_self_path, (char *)"full-stderr", limit_arg, NULL};
		execv(g_self_path, args);
		_exit(127);
	}
	close(pipefd[1]);

	int status = 0;
	pid_t waited = 0;
	for (int i = 0; i < 500; i++) {
		waited = waitpid(pid, &status, WNOHANG);
		if (waited == pid) {
			close(pipefd[0]);
			return status;
		}
		if (waited == -1 && errno != EINTR) {
			fprintf(stderr, "FAIL watchdog-test: waitpid: %s\n",
			        strerror(errno));
			close(pipefd[0]);
			return -1;
		}
		sleep_ms(10);
	}
	fprintf(stderr,
	        "FAIL watchdog-test: child blocked on a full stderr pipe\n");
	(void)kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
	}
	close(pipefd[0]);
	return -1;
}

static int spawn_child(const char *mode, uint64_t limit,
                       char *stderr_out, size_t stderr_cap)
{
	if (g_self_path[0] == '\0') {
		fprintf(stderr, "FAIL watchdog-test: missing executable path\n");
		return -1;
	}
	int capture = stderr_out != NULL && stderr_cap > 0;
	if (capture) {
		stderr_out[0] = '\0';
	}
	int err_pipe[2] = { -1, -1 };
	if (capture && pipe(err_pipe) != 0) {
		fprintf(stderr, "FAIL watchdog-test: pipe: %s\n", strerror(errno));
		return -1;
	}
	char limit_arg[32];
	snprintf(limit_arg, sizeof(limit_arg), "%llu",
	         (unsigned long long)limit);
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL watchdog-test: fork: %s\n", strerror(errno));
		if (capture) {
			close(err_pipe[0]);
			close(err_pipe[1]);
		}
		return -1;
	}
	if (pid == 0) {
		if (capture) {
			if (dup2(err_pipe[1], STDERR_FILENO) < 0) {
				_exit(127);
			}
			close(err_pipe[0]);
			close(err_pipe[1]);
		}
		char *args[] = {g_self_path, (char *)mode, limit_arg, NULL};
		execv(g_self_path, args);
		_exit(127);
	}
	if (capture) {
		close(err_pipe[1]);
		size_t used = 0;
		for (;;) {
			char buf[256];
			ssize_t n = read(err_pipe[0], buf, sizeof(buf));
			if (n < 0 && errno == EINTR) {
				continue;
			}
			if (n <= 0) {
				break;
			}
			if (used + 1u < stderr_cap) {
				size_t room = stderr_cap - 1u - used;
				size_t copy = (size_t)n < room ? (size_t)n : room;
				memcpy(stderr_out + used, buf, copy);
				used += copy;
				stderr_out[used] = '\0';
			}
		}
		close(err_pipe[0]);
	}
	int status = 0;
	pid_t waited = -1;
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited != pid) {
		fprintf(stderr, "FAIL watchdog-test: waitpid: %s\n", strerror(errno));
		return -1;
	}
	return status;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);

	if (argc > 1 && strcmp(argv[1], "survive") == 0) {
		uint64_t limit = 0;
		if (argc != 3 || !parse_u64(argv[2], &limit)) {
			return 9;
		}
		return child_survive(limit);
	}
	if (argc > 1 && strcmp(argv[1], "grow") == 0) {
		uint64_t limit = 0;
		if (argc != 3 || !parse_u64(argv[2], &limit)) {
			return 9;
		}
		return child_grow(limit);
	}
	if (argc > 1 && strcmp(argv[1], "full-stderr") == 0) {
		uint64_t limit = 0;
		if (argc != 3 || !parse_u64(argv[2], &limit)) {
			return 9;
		}
		return child_full_stderr(limit);
	}
	if (argc > 1 && strcmp(argv[1], "fail-closed") == 0) {
		uint64_t limit = 0;
		if (argc != 3 || !parse_u64(argv[2], &limit)) {
			return 9;
		}
		return child_fail_closed(limit);
	}
	if (argc != 1) {
		return 2;
	}

	ssize_t self_len = readlink("/proc/self/exe", g_self_path,
	                            sizeof(g_self_path) - 1u);
	if (self_len <= 0) {
		fprintf(stderr, "FAIL watchdog-test: readlink(/proc/self/exe): %s\n",
		        strerror(errno));
		return 1;
	}
	g_self_path[self_len] = '\0';

	unsigned char *launcher = alloc_touch(TEST_LAUNCHER_BYTES);
	if (launcher == NULL) {
		fprintf(stderr, "FAIL watchdog-test: launcher allocation failed\n");
		return 1;
	}
	int survive_status = spawn_child("survive", TEST_WATCHDOG_LIMIT,
	                                 NULL, 0);
	free(launcher);
	g_hold = NULL;
	bool survive_ok =
	    WIFEXITED(survive_status) && WEXITSTATUS(survive_status) == 0;
	check("launcher-memory-excluded", survive_ok);
	if (!survive_ok) {
		fprintf(stderr,
		        "FAIL launcher-memory-excluded: child status=0x%x limit=%llu\n",
		        survive_status,
		        (unsigned long long)TEST_WATCHDOG_LIMIT);
	}

	int grow_status = spawn_child("grow", TEST_WATCHDOG_LIMIT, NULL, 0);
	bool grow_ok = WIFEXITED(grow_status) &&
	               WEXITSTATUS(grow_status) == GVX_GPU_EXIT_MEMORY_LIMIT;
	check("worker-growth-enforced", grow_ok);
	if (!grow_ok) {
		fprintf(stderr,
		        "FAIL worker-growth-enforced: child status=0x%x want exit %d\n",
		        grow_status, GVX_GPU_EXIT_MEMORY_LIMIT);
	}

	int fail_status = spawn_child("fail-closed", TEST_WATCHDOG_LIMIT,
	                              NULL, 0);
	bool fail_ok = WIFEXITED(fail_status) &&
	               WEXITSTATUS(fail_status) == GVX_GPU_EXIT_CONFINE;
	check("watchdog-sampling-failure-exits", fail_ok);
	if (!fail_ok) {
		fprintf(stderr,
		        "FAIL watchdog-sampling-failure-exits: child status=0x%x"
		        " want exit %d\n",
		        fail_status, GVX_GPU_EXIT_CONFINE);
	}

	int full_pipe_status = spawn_full_stderr_child(1);
	bool full_pipe_ok = WIFEXITED(full_pipe_status) &&
	                    WEXITSTATUS(full_pipe_status) ==
	                        GVX_GPU_EXIT_MEMORY_LIMIT;
	check("full-stderr-pipe-exits", full_pipe_ok);
	if (!full_pipe_ok) {
		fprintf(stderr,
		        "FAIL full-stderr-pipe-exits: child status=0x%x"
		        " want exit %d\n",
		        full_pipe_status, GVX_GPU_EXIT_MEMORY_LIMIT);
	}

	printf("watchdog-linux-test: %s\n", g_failures ? "FAIL" : "PASS");
	return g_failures ? 1 : 0;
}
