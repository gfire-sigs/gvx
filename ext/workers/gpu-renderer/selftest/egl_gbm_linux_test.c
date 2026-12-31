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
 * GPU-free Linux test for the EGL/GBM renderer context callbacks in
 * src/egl_gbm_linux.c. It needs no render node. The callbacks are exercised
 * before EGL display initialization:
 *
 * 1. A failed startup context creation returns NULL so vrend can try a lower
 *    GL version.
 * 2. A required context that cannot be created reaches make_current(NULL)
 *    because pinned vrend_renderer_create_sub_ctx ignores the create result;
 *    the worker must exit with GVX_GPU_EXIT_INIT instead of reporting success.
 * 3. A required context that cannot bind exits with GVX_GPU_EXIT_INIT instead
 *    of leaving an old context current and reporting success.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "src/renderer.h"

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_failures;

static void check(const char *name, bool ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok) {
		g_failures++;
	}
}

/* Stubs for the confinement symbols referenced by egl_gbm_linux.c. */
bool confine_rdev_is_render_node(dev_t rdev)
{
	(void)rdev;
	return false;
}

int confine_validate_render_node_fds(int render_fd, char *err, size_t err_len)
{
	(void)render_fd;
	if (err != NULL && err_len > 0) {
		err[0] = '\0';
	}
	return -1;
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

static int run_child(void (*fn)(void))
{
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL egl-gbm-test: fork: %s\n", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		fn();
		_exit(1);
	}
	int status = 0;
	for (int i = 0; i < 100; i++) {
		pid_t waited = waitpid(pid, &status, WNOHANG);
		if (waited == pid) {
			return status;
		}
		if (waited == -1 && errno != EINTR) {
			fprintf(stderr, "FAIL egl-gbm-test: waitpid: %s\n",
			        strerror(errno));
			return -1;
		}
		sleep_ms(10);
	}
	fprintf(stderr, "FAIL egl-gbm-test: child did not exit\n");
	(void)kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
	}
	return -1;
}

static void child_missing_context(void)
{
	(void)gl_cgl_make_current(NULL, 0, NULL);
}

static void child_bind_failure(void)
{
	(void)gl_cgl_make_current(NULL, 0,
	                          (virgl_renderer_gl_context)(uintptr_t)1);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	struct virgl_renderer_gl_ctx_param param = {0};
	param.major_ver = 4;
	param.minor_ver = 6;

	virgl_renderer_gl_context startup_ctx =
	    gl_cgl_create_context(NULL, 0, &param);
	check("startup-create-failure-returns-null", startup_ctx == NULL);
	check("startup-create-null-param-returns-null",
	      gl_cgl_create_context(NULL, 0, NULL) == NULL);

	int missing_status = run_child(child_missing_context);
	bool missing_ok = WIFEXITED(missing_status) &&
	                  WEXITSTATUS(missing_status) == GVX_GPU_EXIT_INIT;
	check("required-context-missing-exits-init", missing_ok);
	if (!missing_ok) {
		fprintf(stderr,
		        "FAIL required-context-missing-exits-init: status=0x%x"
		        " want exit %d\n",
		        missing_status, GVX_GPU_EXIT_INIT);
	}

	int bind_status = run_child(child_bind_failure);
	bool bind_ok = WIFEXITED(bind_status) &&
	               WEXITSTATUS(bind_status) == GVX_GPU_EXIT_INIT;
	check("required-context-bind-failure-exits-init", bind_ok);
	if (!bind_ok) {
		fprintf(stderr,
		        "FAIL required-context-bind-failure-exits-init:"
		        " status=0x%x want exit %d\n",
		        bind_status, GVX_GPU_EXIT_INIT);
	}

	printf("egl-gbm-linux-test: %s\n", g_failures ? "FAIL" : "PASS");
	return g_failures ? 1 : 0;
}
