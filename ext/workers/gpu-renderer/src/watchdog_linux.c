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
 * Linux memory watchdog. The macOS worker samples phys_footprint through
 * task_info; the Linux equivalent is VmHWM from /proc/self/status. VmHWM is
 * the resident-set high-water mark of the worker address space since exec.
 * An exec creates a new mm, so VmHWM excludes the launcher's pre-exec peak
 * that getrusage(RUSAGE_SELF).ru_maxrss can carry across exec. The value is
 * conservative because it counts resident shared and file-backed pages.
 *
 * confine_linux.c opens /proc/self/status before seccomp, classifies that
 * exact descriptor with its own role, includes it in the pre-TSYNC snapshot,
 * and pins it against close. The watchdog reads and seeks that pinned
 * descriptor only; the filter needs no path or open grant for the metric.
 * The filter allows nanosleep, futex, and glibc's pthread_create clone
 * flags, so the detached thread starts and runs
 * after confinement. confine.h rejects libcs whose thread creation uses a
 * different flag set.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "renderer.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>

#define GVX_WATCHDOG_STATUS_BUF_BYTES 512u
#define GVX_WATCHDOG_VMHWM_PREFIX "VmHWM:"
#define GVX_WATCHDOG_MAX_SAMPLE_FAILURES 4u

static uint64_t g_watchdog_limit = 0;
static atomic_bool g_watchdog_armed = false;
static int g_watchdog_status_fd = -1;

void watchdog_set_status_fd(int fd)
{
	g_watchdog_status_fd = fd;
}

enum watchdog_parse_state {
	WPS_LINE_START,
	WPS_PREFIX,
	WPS_SKIP,
	WPS_VALUE_SPACE,
	WPS_VALUE_DIGITS,
	WPS_UNIT_SPACE,
	WPS_UNIT_K,
	WPS_UNIT_B,
};

int watchdog_sample_footprint(uint64_t *out_bytes)
{
	static const char prefix[] = GVX_WATCHDOG_VMHWM_PREFIX;
	if (g_watchdog_status_fd < 0 || out_bytes == NULL) {
		return EIO;
	}
	if (lseek(g_watchdog_status_fd, 0, SEEK_SET) < 0) {
		return errno != 0 ? errno : EIO;
	}

	char buf[GVX_WATCHDOG_STATUS_BUF_BYTES];
	enum watchdog_parse_state state = WPS_LINE_START;
	size_t prefix_idx = 0;
	uint64_t kib = 0;
	for (;;) {
		ssize_t n = read(g_watchdog_status_fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return errno != 0 ? errno : EIO;
		}
		if (n == 0) {
			return EIO;
		}
		for (ssize_t i = 0; i < n; i++) {
			char c = buf[i];
			switch (state) {
			case WPS_LINE_START:
				if (c == 'V') {
					state = WPS_PREFIX;
					prefix_idx = 1;
				} else if (c != '\n') {
					state = WPS_SKIP;
				}
				break;
			case WPS_PREFIX:
				if (prefix_idx < sizeof(prefix) - 1u &&
				    c == prefix[prefix_idx]) {
					prefix_idx++;
					if (prefix_idx == sizeof(prefix) - 1u) {
						state = WPS_VALUE_SPACE;
					}
				} else if (c == '\n') {
					state = WPS_LINE_START;
				} else {
					state = WPS_SKIP;
				}
				break;
			case WPS_SKIP:
				if (c == '\n') {
					state = WPS_LINE_START;
				}
				break;
			case WPS_VALUE_SPACE:
				if (c == ' ' || c == '\t') {
					break;
				}
				if (c < '0' || c > '9') {
					return EIO;
				}
				kib = (uint64_t)(c - '0');
				state = WPS_VALUE_DIGITS;
				break;
			case WPS_VALUE_DIGITS:
				if (c >= '0' && c <= '9') {
					uint64_t digit = (uint64_t)(c - '0');
					if (kib > (UINT64_MAX - digit) / 10u) {
						return EIO;
					}
					kib = kib * 10u + digit;
				} else if (c == ' ' || c == '\t') {
					state = WPS_UNIT_SPACE;
				} else {
					return EIO;
				}
				break;
			case WPS_UNIT_SPACE:
				if (c == ' ' || c == '\t') {
					break;
				}
				if (c != 'k') {
					return EIO;
				}
				state = WPS_UNIT_K;
				break;
			case WPS_UNIT_K:
				if (c != 'B') {
					return EIO;
				}
				state = WPS_UNIT_B;
				break;
			case WPS_UNIT_B:
				if (c != '\n') {
					return EIO;
				}
				if (kib == 0 || kib > UINT64_MAX / 1024u) {
					return EIO;
				}
				*out_bytes = kib * 1024u;
				return 0;
			default:
				return EIO;
			}
		}
	}
}

void watchdog_arm(void)
{
	atomic_store_explicit(&g_watchdog_armed, true, memory_order_release);
}

static void *watchdog_thread(void *arg)
{
	(void)arg;
	const struct timespec period = {
		.tv_sec = GVX_GPU_WATCHDOG_PERIOD_MILLIS / 1000u,
		.tv_nsec = (long)(GVX_GPU_WATCHDOG_PERIOD_MILLIS % 1000u) * 1000000L,
	};

	unsigned consecutive_failures = 0;
	for (;;) {
		struct timespec rem = period;
		while (nanosleep(&rem, &rem) != 0 && errno == EINTR) {
		}

		if (!atomic_load_explicit(&g_watchdog_armed, memory_order_acquire)) {
			continue;
		}

		uint64_t footprint = 0;
		int sample_err = watchdog_sample_footprint(&footprint);
		if (sample_err != 0) {
			consecutive_failures++;
			if (consecutive_failures >= GVX_WATCHDOG_MAX_SAMPLE_FAILURES) {
				/* Avoid blocking diagnostics and driver atexit handlers. */
				_exit(GVX_GPU_EXIT_CONFINE);
			}
			continue;
		}
		consecutive_failures = 0;
		if (footprint > g_watchdog_limit) {
			/* Avoid blocking diagnostics and driver atexit handlers. */
			_exit(GVX_GPU_EXIT_MEMORY_LIMIT);
		}
	}
	return NULL;
}

int watchdog_start(uint64_t limit_bytes)
{
	if (limit_bytes == 0) {
		return 0;
	}

	/* Take one sample before starting the thread so start fails fast if blocked. */
	uint64_t initial = 0;
	int err = watchdog_sample_footprint(&initial);
	if (err != 0) {
		return err;
	}

	g_watchdog_limit = limit_bytes;
	atomic_store_explicit(&g_watchdog_armed, false, memory_order_relaxed);

	pthread_attr_t attr;
	err = pthread_attr_init(&attr);
	if (err != 0) {
		return err;
	}
	err = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if (err != 0) {
		(void)pthread_attr_destroy(&attr);
		return err;
	}

	pthread_t tid;
	err = pthread_create(&tid, &attr, watchdog_thread, NULL);
	(void)pthread_attr_destroy(&attr);
	return err;
}
