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
 * Standalone Linux seccomp selftest for src/confine_linux.c. Compiled directly
 * against the unmodified src/confine_linux.c; no renderer/virgl/vulkan stubs:
 *
 *   gcc -std=c11 -O2 -Wall -Wextra -Wshadow -Wstrict-prototypes \
 *       -Wmissing-prototypes -Wformat=2 -Iext/workers/gpu-renderer \
 *       ext/workers/gpu-renderer/src/confine_linux.c \
 *       ext/workers/gpu-renderer/selftest/confine_linux_test.c \
 *       -o confine_linux_test -lpthread && ./confine_linux_test
 *
 * Runs unprivileged: confine_install_fd_policy() sets PR_SET_NO_NEW_PRIVS and
 * installs the real dynamic worker filter with TSYNC for an explicit
 * prevalidated fd set that includes the pinned /proc/self/status metric file.
 * Denied calls return EPERM/EACCES (not kill), so the test continues. The
 * inherited control socket is fixed at GVX_GPU_SOCKET_FD.
 */

#define _GNU_SOURCE

#include "src/confine.h"
#include "gvx_gpu_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Local generic ioctl request with the DRM ioctl type number 'd'. The seccomp
 * filter classifies ioctl requests by their type field, so the GPU-free test
 * does not need libdrm or a kernel DRM UAPI header. /dev/zero has no ioctl
 * handler and returns ENOTTY when this request reaches the kernel.
 */
#define GVX_SELFTEST_DRM_IOCTL _IOWR('d', 0x00, int)

static int g_failures;

/* Prints one PASS/FAIL result line and counts failures. */
static void check(const char *name, bool ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok)
		g_failures++;
}

/* A denied probe returns -1 with EPERM/EACCES; anything else is a failure. */
static void check_denied(const char *name, long rc, int err)
{
	if (rc < 0 && (err == EPERM || err == EACCES)) {
		printf("PASS %s\n", name);
		return;
	}
	g_failures++;
	printf("FAIL %s: rc=%ld errno=%d (%s)\n", name, rc, err, strerror(err));
}

/*
 * Verifies the raw native SYS_fstat helper against libc fstat before
 * confinement. A struct stat ABI mismatch would show up as different metadata
 * even though the compile-time layout checks passed for the built headers.
 */
static bool native_stat_matches_libc(int fd)
{
	struct stat libc_st, native_st;
	if (fstat(fd, &libc_st) != 0 || confine_fstat(fd, &native_st) != 0) {
		printf("native stat probe fd %d: %s\n", fd, strerror(errno));
		return false;
	}
	return libc_st.st_dev == native_st.st_dev &&
	       libc_st.st_ino == native_st.st_ino &&
	       libc_st.st_nlink == native_st.st_nlink &&
	       libc_st.st_mode == native_st.st_mode &&
	       libc_st.st_uid == native_st.st_uid &&
	       libc_st.st_gid == native_st.st_gid &&
	       libc_st.st_rdev == native_st.st_rdev &&
	       libc_st.st_size == native_st.st_size &&
	       libc_st.st_blksize == native_st.st_blksize &&
	       libc_st.st_blocks == native_st.st_blocks;
}

/* Production recheck expected to succeed: print its error when it does not. */
static void check_recheck_ok(const char *name, int rc, const char *err)
{
	if (rc == 0) {
		printf("PASS %s\n", name);
		return;
	}
	g_failures++;
	printf("FAIL %s: %s\n", name,
	       err != NULL && err[0] != '\0' ? err : "unknown recheck failure");
}

/* Production recheck expected to reject with a diagnostic matching want. */
static void check_recheck_rejects(const char *name, int rc, const char *err,
                                  const char *want)
{
	if (rc != 0 && err != NULL && strstr(err, want) != NULL) {
		printf("PASS %s\n", name);
		return;
	}
	g_failures++;
	printf("FAIL %s: rc=%d err=%s (want rejection containing \"%s\")\n",
	       name, rc, err != NULL && err[0] != '\0' ? err : "<empty>", want);
}

/*
 * Covers the production dumpability path in a child so the test process keeps
 * its own core and dump settings. No render node is needed.
 */
static bool check_production_dumpability(void)
{
	pid_t pid = fork();
	if (pid < 0) {
		printf("FAIL production-dumpability: fork: %s\n", strerror(errno));
		return false;
	}
	if (pid == 0) {
		char err[128] = {0};
		if (confine_disable_dumps(err, sizeof(err)) != 0) {
			_exit(2);
		}
		struct rlimit core;
		if (getrlimit(RLIMIT_CORE, &core) != 0) {
			_exit(3);
		}
		if (core.rlim_cur != 0 || core.rlim_max != 0) {
			_exit(4);
		}
		if (prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
			_exit(5);
		}
		_exit(0);
	}
	int status = 0;
	pid_t waited = -1;
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited != pid) {
		printf("FAIL production-dumpability: waitpid: %s\n",
		       waited < 0 ? strerror(errno) : "unexpected child");
		return false;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		return true;
	}
	if (WIFEXITED(status)) {
		printf("FAIL production-dumpability: child exit %d\n", WEXITSTATUS(status));
	} else {
		printf("FAIL production-dumpability: child status 0x%x\n", status);
	}
	return false;
}

/* Covers the pure DRM/accel device classification with synthetic rdevs. */
static void check_drm_classification(void)
{
	const dev_t render = makedev(226, 128);
	const dev_t target = makedev(226, 128);

	check("classify-render-node-selected",
	      confine_classify_fd(S_IFCHR | 0600, render, target) == CONFINE_FD_SELECTED_NODE);
	check("classify-reject-primary-card",
	      confine_classify_fd(S_IFCHR | 0600, makedev(226, 0), target) ==
	          CONFINE_FD_UNEXPECTED_DRM);
	check("classify-reject-control-node",
	      confine_classify_fd(S_IFCHR | 0600, makedev(226, 64), target) ==
	          CONFINE_FD_UNEXPECTED_DRM);
	check("classify-reject-other-render-node",
	      confine_classify_fd(S_IFCHR | 0600, makedev(226, 129), target) ==
	          CONFINE_FD_UNEXPECTED_DRM);
	check("classify-reject-accel-node",
	      confine_classify_fd(S_IFCHR | 0600, makedev(261, 0), target) ==
	          CONFINE_FD_UNEXPECTED_DRM);
	check("classify-ignore-other-char-device",
	      confine_classify_fd(S_IFCHR | 0600, makedev(1, 3), target) ==
	          CONFINE_FD_IGNORE);
	check("classify-ignore-regular-file",
	      confine_classify_fd(S_IFREG | 0600, target, target) == CONFINE_FD_IGNORE);

	check("render-node-helper-render-minor",
	      confine_rdev_is_render_node(makedev(226, 128)));
	check("render-node-helper-extended-minor",
	      confine_rdev_is_render_node(makedev(226, 200)));
	check("render-node-helper-rejects-primary",
	      !confine_rdev_is_render_node(makedev(226, 0)));
	check("render-node-helper-rejects-accel",
	      !confine_rdev_is_render_node(makedev(261, 0)));
}

/* Covers the explicit retained descriptor roles with synthetic file modes. */
static void check_fd_roles(void)
{
	const dev_t target = makedev(226, 128);
	const dev_t null_rdev = makedev(1, 3);
	const dev_t other_chr = makedev(1, 5); /* /dev/zero: not conventional stdio */
	const dev_t tty_pts = makedev(136, 0);
	const dev_t tty_console = makedev(4, 1);
	const dev_t tty_alt = makedev(5, 0);
	const mode_t reg = S_IFREG | 0600;
	const mode_t fifo = S_IFIFO | 0600;
	const mode_t chr = S_IFCHR | 0600;
	const mode_t dir = S_IFDIR | 0700;
	const mode_t sock = S_IFSOCK | 0600;
	const mode_t blk = S_IFBLK | 0600;
	const mode_t anon = 0600;

	check("role-selected-device",
	      confine_classify_role(8, chr, target, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_SELECTED_NODE);
	check("role-control-socket",
	      confine_classify_role(3, sock, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_CONTROL);
	check("role-control-requires-socket",
	      confine_classify_role(3, reg, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-proc-scan-dir",
	      confine_classify_role(9, dir, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_PROC_SCAN);
	check("role-proc-scan-requires-dir",
	      confine_classify_role(9, reg, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-proc-status-regular",
	      confine_classify_role(11, reg, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_PROC_STATUS);
	check("role-proc-status-requires-regular",
	      confine_classify_role(11, dir, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-proc-status-exact-fd",
	      confine_classify_role(8, reg, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);

	/* Caller-supplied standard streams on fds 0 to 2. */
	check("role-stdio-regular",
	      confine_classify_role(1, reg, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_STDIO);
	check("role-stdio-fifo-anon-pipe",
	      confine_classify_role(0, fifo, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_STDIO);
	check("role-stdio-dev-null",
	      confine_classify_role(2, chr, null_rdev, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_STDIO);
	check("role-stdio-tty-pts",
	      confine_classify_role(0, chr, tty_pts, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_STDIO);
	check("role-stdio-tty-console",
	      confine_classify_role(1, chr, tty_console, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_STDIO);
	check("role-stdio-tty-alt",
	      confine_classify_role(2, chr, tty_alt, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_STDIO);
	check("role-stdio-rejects-other-char",
	      confine_classify_role(1, chr, other_chr, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-stdio-rejects-socket",
	      confine_classify_role(1, sock, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-stdio-rejects-dir",
	      confine_classify_role(1, dir, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-stdio-rejects-block",
	      confine_classify_role(1, blk, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-stdio-rejects-anon-inode",
	      confine_classify_role(1, anon, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);

	/*
	 * No generic close-on-exec helper role: non-stdio descriptors are
	 * unexpected regardless of type or flags, including former helper
	 * fixtures such as close-on-exec regular files, pipes, devices, and
	 * anonymous inodes.
	 */
	check("role-reject-nonstdio-regular",
	      confine_classify_role(8, reg, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-fifo",
	      confine_classify_role(8, fifo, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-dev-null",
	      confine_classify_role(8, chr, null_rdev, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-tty",
	      confine_classify_role(8, chr, tty_pts, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-anon-inode",
	      confine_classify_role(8, anon, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-socket",
	      confine_classify_role(8, sock, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-dir",
	      confine_classify_role(8, dir, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-nonstdio-block",
	      confine_classify_role(8, blk, 0, target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-primary-card",
	      confine_classify_role(8, chr, makedev(226, 0), target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-control-node",
	      confine_classify_role(8, chr, makedev(226, 64), target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-other-render-node",
	      confine_classify_role(8, chr, makedev(226, 129), target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
	check("role-reject-accel-node",
	      confine_classify_role(8, chr, makedev(261, 0), target, 3, 9, 11) ==
	          CONFINE_FD_ROLE_UNEXPECTED);
}

/*
 * Covers snapshot equality, including deleted and closed standard-stream
 * rules, with synthetic bounded fixtures.
 */
static void check_fd_snapshot_equality(void)
{
	struct confine_fd_identity stdio_reg = {
		.dev = 6, .ino = 100, .type = S_IFREG, .rdev = 0,
	};
	struct confine_fd_identity stdio_pipe = {
		.dev = 7, .ino = 101, .type = S_IFIFO, .rdev = 0,
	};
	struct confine_fd_identity control_sock = {
		.dev = 8, .ino = 102, .type = S_IFSOCK, .rdev = 0,
	};
	struct confine_fd_identity proc_status_reg = {
		.dev = 9, .ino = 103, .type = S_IFREG, .rdev = 0,
	};
	struct confine_fd_snapshot base;
	memset(&base, 0, sizeof(base));
	base.count = 4;
	base.entries[0] = (struct confine_retained_fd){
		.fd = STDIN_FILENO,
		.role = CONFINE_FD_ROLE_STDIO,
		.identity = stdio_reg,
	};
	base.entries[1] = (struct confine_retained_fd){
		.fd = STDOUT_FILENO,
		.role = CONFINE_FD_ROLE_STDIO,
		.identity = stdio_pipe,
	};
	base.entries[2] = (struct confine_retained_fd){
		.fd = 3,
		.role = CONFINE_FD_ROLE_CONTROL,
		.identity = control_sock,
	};
	base.entries[3] = (struct confine_retained_fd){
		.fd = 10,
		.role = CONFINE_FD_ROLE_PROC_STATUS,
		.identity = proc_status_reg,
	};

	struct confine_fd_snapshot actual = base;
	check("snapshot-equal-same-roles-identities",
	      confine_fd_snapshots_equal(&base, &actual));

	/* A standard stream closed before the snapshot stays absent. */
	struct confine_fd_snapshot closed_a = base;
	closed_a.entries[0] = closed_a.entries[1];
	closed_a.entries[1] = closed_a.entries[2];
	closed_a.entries[2] = closed_a.entries[3];
	closed_a.count = 3;
	struct confine_fd_snapshot closed_b = closed_a;
	check("snapshot-equal-closed-standard-stream-absent",
	      confine_fd_snapshots_equal(&closed_a, &closed_b));

	actual = closed_a;
	actual.entries[actual.count++] = base.entries[0];
	check("snapshot-rejects-reintroduced-closed-stdio",
	      !confine_fd_snapshots_equal(&closed_a, &actual));

	actual = base;
	actual.count = 3;
	actual.entries[0] = base.entries[1];
	actual.entries[1] = base.entries[2];
	actual.entries[2] = base.entries[3];
	check("snapshot-rejects-missing-standard-stream",
	      !confine_fd_snapshots_equal(&base, &actual));

	actual = base;
	actual.entries[3].identity.ino++;
	check("snapshot-rejects-proc-status-identity-change",
	      !confine_fd_snapshots_equal(&base, &actual));

	actual = base;
	actual.entries[3].role = CONFINE_FD_ROLE_CONTROL;
	check("snapshot-rejects-proc-status-role-change",
	      !confine_fd_snapshots_equal(&base, &actual));

	actual = base;
	actual.entries[0].identity.ino++;
	check("snapshot-rejects-stdio-identity-change",
	      !confine_fd_snapshots_equal(&base, &actual));

	actual = base;
	actual.entries[0].role = CONFINE_FD_ROLE_CONTROL;
	check("snapshot-rejects-role-change",
	      !confine_fd_snapshots_equal(&base, &actual));

	actual = base;
	actual.entries[actual.count++] = (struct confine_retained_fd){
		.fd = 8,
		.role = CONFINE_FD_ROLE_SELECTED_NODE,
		.identity = {
			.dev = 9, .ino = 104, .type = S_IFCHR,
			.rdev = makedev(226, 128),
		},
	};
	check("snapshot-rejects-extra-selected-node",
	      !confine_fd_snapshots_equal(&base, &actual));
}

/* Reads/writes exactly len bytes, retrying EINTR. Returns 0 on success. */
static int io_all(int fd, void *buf, size_t len, bool writing)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = writing ? write(fd, (const char *)buf + off, len - off)
		                    : read(fd, (char *)buf + off, len - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		off += (size_t)n;
	}
	return 0;
}

/*
 * Move a socketpair worker end to the fixed inherited fd GVX_GPU_SOCKET_FD.
 * Both ends are duplicated to high fds first so dup2 onto 3 cannot close one
 * of the pair. The peer end is returned in *peer_fd.
 */
static int setup_control_socket(int *peer_fd)
{
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return -1;

	int w = fcntl(sv[0], F_DUPFD_CLOEXEC, 16);
	int p = fcntl(sv[1], F_DUPFD_CLOEXEC, 16);
	int saved = errno;
	close(sv[0]);
	close(sv[1]);
	if (w < 0 || p < 0)
		goto fail;

	if (dup2(w, GVX_GPU_SOCKET_FD) < 0) {
		saved = errno;
		goto fail;
	}
	close(w);
	*peer_fd = p;
	return GVX_GPU_SOCKET_FD;

fail:
	if (w >= 0)
		close(w);
	if (p >= 0)
		close(p);
	errno = saved;
	return -1;
}

/* go_fd: main->thread release; result_fd: thread->main open result. */
struct pre_args { int go_fd; int result_fd; };
struct pre_result { int open_rc; int open_errno; };

/* Blocks until released after the filter installs, then open()s; TSYNC denies it. */
static void *preexisting_thread(void *arg)
{
	const struct pre_args *a = arg;
	char b;
	while (read(a->go_fd, &b, 1) < 0 && errno == EINTR) {
	}

	int fd = open("/etc/passwd", O_RDONLY);
	int err = errno;
	if (fd >= 0)
		close(fd);

	struct pre_result res = { fd, err };
	(void)io_all(a->result_fd, &res, sizeof(res), true);
	return NULL;
}

/* Started after confinement; proves clone(CLONE_THREAD|...) is allowed. */
static void *post_lock_thread(void *arg)
{
	char token = 'T';
	(void)io_all(*(int *)arg, &token, 1, true);
	return NULL;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	check_drm_classification();
	check_fd_roles();
	check_fd_snapshot_equality();
	check("production-dumpability", check_production_dumpability());

	/*
	 * Benign deleted standard-stream fixture: make stdin a regular file and
	 * unlink it while keeping fd 0 open. Deletion does not change the open
	 * file identity, so the pre-TSYNC snapshot and post-TSYNC recheck agree.
	 */
	char stdin_path[] = "/tmp/gvx-confine-stdio-XXXXXX";
	int stdin_tmp = mkstemp(stdin_path);
	if (stdin_tmp < 0 || unlink(stdin_path) != 0) {
		printf("FATAL deleted stdin fixture: %s\n", strerror(errno));
		if (stdin_tmp >= 0) {
			close(stdin_tmp);
		}
		return 1;
	}
	if (stdin_tmp != STDIN_FILENO) {
		if (dup2(stdin_tmp, STDIN_FILENO) < 0) {
			printf("FATAL dup2 deleted stdin: %s\n", strerror(errno));
			close(stdin_tmp);
			return 1;
		}
		close(stdin_tmp);
	}
	struct stat deleted_stdin_st;
	check("deleted-stdin-fixture-unlinked",
	      fstat(STDIN_FILENO, &deleted_stdin_st) == 0 &&
	          S_ISREG(deleted_stdin_st.st_mode) &&
	          deleted_stdin_st.st_nlink == 0);

	int peer_fd = -1;
	if (setup_control_socket(&peer_fd) < 0) {
		printf("FATAL control socket: %s\n", strerror(errno));
		return 1;
	}

	int go_pipe[2], res_pipe[2], new_pipe[2];
	if (pipe2(go_pipe, O_CLOEXEC) != 0 || pipe2(res_pipe, O_CLOEXEC) != 0 ||
	    pipe2(new_pipe, O_CLOEXEC) != 0) {
		printf("FATAL pipe: %s\n", strerror(errno));
		return 1;
	}

	/*
	 * GPU-free prevalidated fds. drm_standin is the selected-device stand-in
	 * and normal_fd is an unrelated close-on-exec non-stdio descriptor that
	 * the former generic helper role would have admitted. They are different
	 * character devices, so the contrast proves the grant is bound to the
	 * exact descriptor number rather than the file type. An extra descriptor
	 * to the selected device exercises the exact-set check, and an inherited
	 * regular file exercises the unexpected-role rejection. All must exist
	 * before the filter because open() is denied afterward.
	 */
	int drm_standin = open("/dev/zero", O_RDWR);
	int normal_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	int extra_drm = open("/dev/zero", O_RDWR | O_CLOEXEC);
	int inherited_fd = open("/etc/passwd", O_RDONLY);
	if (drm_standin < 0 || normal_fd < 0 || extra_drm < 0 ||
	    inherited_fd < 0) {
		printf("FATAL open standin: %s\n", strerror(errno));
		return 1;
	}
	struct stat drm_st, control_st;
	if (fstat(drm_standin, &drm_st) != 0 ||
	    fstat(GVX_GPU_SOCKET_FD, &control_st) != 0) {
		printf("FATAL fstat standin: %s\n", strerror(errno));
		return 1;
	}

	/*
	 * The production post-initialization validator rejects a descriptor
	 * that is not a DRM render node. /dev/zero is the GPU-free stand-in and
	 * must be rejected before any filter exists.
	 */
	char validate_err[256] = {0};
	check("validate-render-node-rejects-standin",
	      confine_validate_render_node_fds(drm_standin, validate_err,
	                                       sizeof(validate_err)) != 0 &&
	          strstr(validate_err, "render node") != NULL);

	/*
	 * Open /proc/self/fd and an unrelated directory before the filter. After
	 * TSYNC open/openat are denied. The filter pins only the /proc/self/fd
	 * descriptor number for getdents64, so the production post-filter recheck
	 * can re-read it while other directory descriptors stay denied.
	 */
	int proc_fd_dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int other_dir = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int proc_status_fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (proc_fd_dir < 0 || other_dir < 0 || proc_status_fd < 0) {
		printf("FATAL open proc descriptor: %s\n", strerror(errno));
		return 1;
	}
	struct stat proc_st, proc_status_st;
	if (fstat(proc_fd_dir, &proc_st) != 0 ||
	    fstat(proc_status_fd, &proc_status_st) != 0 ||
	    !S_ISREG(proc_status_st.st_mode)) {
		printf("FATAL fstat proc descriptor: %s\n", strerror(errno));
		return 1;
	}

	/* Native SYS_fstat ABI agrees with libc fstat before confinement. */
	check("native-fstat-regular-matches-libc",
	      native_stat_matches_libc(STDIN_FILENO));
	check("native-fstat-char-matches-libc",
	      native_stat_matches_libc(drm_standin));
	check("native-fstat-socket-matches-libc",
	      native_stat_matches_libc(GVX_GPU_SOCKET_FD));
	check("native-fstat-dir-matches-libc",
	      native_stat_matches_libc(proc_fd_dir));
	check("native-fstat-proc-status-matches-libc",
	      native_stat_matches_libc(proc_status_fd));

	int drm_fds[1] = { drm_standin };
	struct confine_fd_policy policy = {
		.drm_fds = drm_fds,
		.drm_fd_count = 1,
		.control_fd = GVX_GPU_SOCKET_FD,
		.proc_fd_dir = proc_fd_dir,
		.proc_status_fd = proc_status_fd,
	};

	/*
	 * Snapshot the intended retained roles and identities before TSYNC. The
	 * test scaffolding descriptors are intentionally outside this snapshot;
	 * production's pre-TSYNC scan rejects any unexpected descriptor first.
	 */
	struct confine_fd_snapshot expected;
	char err[256] = {0};
	if (confine_snapshot_fd_roles(&policy, drm_st.st_rdev, &expected,
	                              err, sizeof(err)) != 0) {
		printf("FATAL confine_snapshot_fd_roles: %s\n",
		       err[0] != '\0' ? err : "unknown error");
		return 1;
	}
	bool deleted_stdio_recorded = false;
	bool proc_status_recorded = false;
	for (size_t i = 0; i < expected.count; i++) {
		if (expected.entries[i].fd == STDIN_FILENO &&
		    expected.entries[i].role == CONFINE_FD_ROLE_STDIO &&
		    expected.entries[i].identity.type == S_IFREG) {
			deleted_stdio_recorded = true;
		}
		if (expected.entries[i].fd == proc_status_fd &&
		    expected.entries[i].role == CONFINE_FD_ROLE_PROC_STATUS &&
		    expected.entries[i].identity.type == S_IFREG) {
			proc_status_recorded = true;
		}
	}
	check("snapshot-records-deleted-stdin", deleted_stdio_recorded);
	check("snapshot-records-proc-status", proc_status_recorded);

	/* A pthread that already exists when the TSYNC filter is installed. */
	struct pre_args pre = { go_pipe[0], res_pipe[1] };
	pthread_t pre_tid;
	int prc = pthread_create(&pre_tid, NULL, preexisting_thread, &pre);
	if (prc != 0) {
		printf("FATAL pthread_create: %s\n", strerror(prc));
		return 1;
	}

	/*
	 * Install the real dynamic worker filter through the factored
	 * prevalidated boundary, synchronizing every thread. drm_standin is the
	 * sole authorized DRM node descriptor; fd 3 is the pinned serving socket.
	 */
	if (confine_install_fd_policy(&policy, err, sizeof(err)) != 0) {
		printf("FATAL confine_install_fd_policy: %s\n",
		       err[0] != '\0' ? err : "unknown error");
		return 1;
	}

	/* TSYNC must have confined the pre-existing pthread. */
	(void)io_all(go_pipe[1], "g", 1, true);
	struct pre_result tres;
	if (io_all(res_pipe[0], &tres, sizeof(tres), false) != 0)
		check("tsync-existing-pthread-open-denied", false); /* no result */
	else
		check_denied("tsync-existing-pthread-open-denied", tres.open_rc, tres.open_errno);
	pthread_join(pre_tid, NULL);

	/*
	 * The pinned /proc/self/fd descriptor allows getdents64. An unrelated
	 * directory descriptor and a fcntl duplicate both fail with EPERM. Close
	 * and replacement of the pinned number also fail, and the directory
	 * descriptor remains usable afterward.
	 */
	char dirbuf[256];
	errno = 0;
	if (lseek(proc_fd_dir, 0, SEEK_SET) < 0) {
		check("allow-getdents-pinned-scan-dir", false);
	} else {
		long gd = syscall(SYS_getdents64, proc_fd_dir, dirbuf, sizeof(dirbuf));
		check("allow-getdents-pinned-scan-dir", gd > 0);
	}
	errno = 0;
	long gd_other = syscall(SYS_getdents64, other_dir, dirbuf, sizeof(dirbuf));
	check_denied("deny-getdents-unrelated-dir", gd_other, errno);

	int dir_alias = fcntl(proc_fd_dir, F_DUPFD_CLOEXEC, 64);
	if (dir_alias < 0) {
		check("deny-getdents-duplicate-scan-dir-fd", false);
	} else {
		errno = 0;
		long gd_alias = syscall(SYS_getdents64, dir_alias, dirbuf,
		                        sizeof(dirbuf));
		check_denied("deny-getdents-duplicate-scan-dir-fd", gd_alias, errno);
		close(dir_alias);
	}

	errno = 0;
	int close_scan_dir = close(proc_fd_dir);
	check_denied("deny-close-scan-dir-pinned", close_scan_dir, errno);

	errno = 0;
	int replace_scan_dir = dup2(other_dir, proc_fd_dir);
	check_denied("deny-replace-scan-dir-pinned", replace_scan_dir, errno);

	errno = 0;
	if (lseek(proc_fd_dir, 0, SEEK_SET) < 0) {
		check("pinned-scan-dir-retained-after-denied-close", false);
	} else {
		long gd_retained = syscall(SYS_getdents64, proc_fd_dir, dirbuf,
		                           sizeof(dirbuf));
		check("pinned-scan-dir-retained-after-denied-close", gd_retained > 0);
	}

	/*
	 * The pinned /proc/self/status descriptor remains readable through the
	 * existing read and lseek rules, and its slot is pinned like the scan
	 * directory.
	 */
	char statusbuf[4096];
	errno = 0;
	ssize_t status_n = -1;
	if (lseek(proc_status_fd, 0, SEEK_SET) >= 0) {
		status_n = read(proc_status_fd, statusbuf, sizeof(statusbuf) - 1);
	}
	if (status_n > 0) {
		statusbuf[status_n] = '\0';
	}
	check("allow-read-pinned-proc-status",
	      status_n > 0 && strstr(statusbuf, "VmHWM:") != NULL);

	errno = 0;
	int close_status = close(proc_status_fd);
	check_denied("deny-close-proc-status-pinned", close_status, errno);

	errno = 0;
	int replace_status = dup2(other_dir, proc_status_fd);
	check_denied("deny-replace-proc-status-pinned", replace_status, errno);

	/* Host open() and socket() are denied from the confined main thread. */
	errno = 0;
	int host_fd = open("/etc/passwd", O_RDONLY);
	int host_err = errno;
	if (host_fd >= 0)
		close(host_fd);
	check_denied("deny-host-open", host_fd, host_err);

	errno = 0;
	int sock_fd = socket(AF_INET, SOCK_STREAM, 0);
	int sock_err = errno;
	if (sock_fd >= 0)
		close(sock_fd);
	check_denied("deny-socket", sock_fd, sock_err);

	/* fork uses clone with SIGCHLD flags (!= PTHREAD_FLAGS) -> EPERM. The child
	 * branch means fork was allowed; _exit at once. wait4 is filtered, so the
	 * best-effort WNOHANG reap is ignored. */
	errno = 0;
	pid_t pid = fork();
	int fork_err = errno;
	if (pid == 0)
		_exit(0);
	if (pid > 0) {
		(void)waitpid(pid, NULL, WNOHANG);
		check("deny-fork", false); /* fork unexpectedly succeeded */
	} else {
		check_denied("deny-fork", pid, fork_err);
	}

	/* execl only returns on failure; /usr/bin/false exits nonzero if allowed. */
	errno = 0;
	int exec_rc = execl("/usr/bin/false", "false", (char *)NULL);
	check_denied("deny-exec", exec_rc, errno);

	/* Post-lock pthread_create must run: clone3 is forced ENOSYS and clone is
	 * allowed only for PTHREAD_FLAGS, so glibc's CLONE_THREAD fallback works. */
	pthread_t new_tid;
	int nrc = pthread_create(&new_tid, NULL, post_lock_thread, &new_pipe[1]);
	if (nrc != 0) {
		check("allow-new-pthread", false);
	} else {
		char token = 0;
		bool ran = io_all(new_pipe[0], &token, 1, false) == 0 && token == 'T';
		check("allow-new-pthread", ran);
		(void)pthread_join(new_tid, NULL);
	}

	/* memfd_create, ordinary I/O, and the worker shrink-seal path are allowed. */
	int mfd = memfd_create("gvx-confine-test", MFD_ALLOW_SEALING);
	if (mfd < 0) {
		check("allow-memfd-create-io", false);
	} else {
		char out[] = "memfd-ok";
		char in[sizeof out] = {0};
		bool ok = ftruncate(mfd, 4096) == 0 &&
		          io_all(mfd, out, sizeof out - 1, true) == 0 &&
		          lseek(mfd, 0, SEEK_SET) >= 0 &&
		          io_all(mfd, in, sizeof out - 1, false) == 0 &&
		          memcmp(in, out, sizeof out - 1) == 0 &&
		          fcntl(mfd, F_GETFD) >= 0 &&
		          fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0 &&
		          fcntl(mfd, F_GET_SEALS) >= 0;
		close(mfd);
		check("allow-memfd-create-io", ok);
	}

	/* sendmsg on the inherited control fd (3) is allowed and reaches the peer. */
	char out_byte = 'X';
	struct iovec iov = { &out_byte, 1 };
	struct msghdr msg = {0};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	errno = 0;
	ssize_t sent = sendmsg(GVX_GPU_SOCKET_FD, &msg, 0);
	check("allow-sendmsg-control-fd", sent == 1);

	char in_byte = 0;
	bool got = io_all(peer_fd, &in_byte, 1, false) == 0 && in_byte == 'X';
	check("control-socket-peer-receives", got);

	/* sendmsg on any other fd is rejected with EPERM. */
	errno = 0;
	ssize_t sent_other = sendmsg(normal_fd, &msg, 0);
	check_denied("deny-sendmsg-noncontrol-fd", sent_other, errno);

	/* --- design-1-2: exact DRM fd scoping and close pinning --- */

	/*
	 * A DRM-class ioctl on the designated protected fd passes the filter and
	 * reaches the kernel. The stand-in is not a DRM device, so the kernel
	 * answers ENOTTY rather than seccomp EPERM.
	 */
	int ioctl_arg = 0;
	errno = 0;
	int io_designated = ioctl(drm_standin, GVX_SELFTEST_DRM_IOCTL, &ioctl_arg);
	check("drm-ioctl-designated-fd-enotty",
	      io_designated < 0 && errno == ENOTTY);

	/*
	 * The identical DRM request on an unrelated, unlisted descriptor is
	 * stopped by the filter with EPERM and never reaches the kernel.
	 */
	errno = 0;
	int io_unrelated = ioctl(normal_fd, GVX_SELFTEST_DRM_IOCTL, &ioctl_arg);
	check_denied("drm-ioctl-unrelated-fd-eperm", io_unrelated, errno);

	/* close() on a protected descriptor is denied with EPERM. */
	errno = 0;
	int close_protected = close(drm_standin);
	check_denied("deny-close-protected-drm-fd", close_protected, errno);

	/* The denied close did not release the slot: the fd is still open. */
	errno = 0;
	int io_retained = ioctl(drm_standin, GVX_SELFTEST_DRM_IOCTL, &ioctl_arg);
	check("protected-fd-retained-after-denied-close",
	      io_retained < 0 && errno == ENOTTY);

	/*
	 * Close every test scaffolding descriptor so only the intended roles
	 * remain, then exercise the production post-TSYNC recheck with the
	 * selected-device stand-in and control socket. Re-enumeration through
	 * the pinned /proc/self/fd directory must see only permitted roles,
	 * retain the policy identities, and match the pre-TSYNC snapshot.
	 */
	close(peer_fd);
	close(other_dir);
	close(go_pipe[0]); close(go_pipe[1]);
	close(res_pipe[0]); close(res_pipe[1]);
	close(new_pipe[0]); close(new_pipe[1]);

	char recheck_err[256] = {0};
	char unexpected_msg[128];
	snprintf(unexpected_msg, sizeof(unexpected_msg),
	         "unexpected retained descriptor %d", normal_fd);
	int recheck_rc = confine_recheck_fd_policy(&policy,
	                                           drm_st.st_rdev,
	                                           control_st.st_dev,
	                                           control_st.st_ino,
	                                           proc_st.st_dev,
	                                           proc_st.st_ino,
	                                           &expected,
	                                           recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-cloexec-nonstdio",
	                      recheck_rc, recheck_err, unexpected_msg);

	/* close() on an ordinary unprotected descriptor is allowed. */
	errno = 0;
	int close_normal = close(normal_fd);
	check("allow-close-normal-fd", close_normal == 0);

	snprintf(unexpected_msg, sizeof(unexpected_msg),
	         "unexpected retained descriptor %d", inherited_fd);
	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-inherited-nonrole",
	                      recheck_rc, recheck_err, unexpected_msg);
	close(inherited_fd);

	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-extra-same-device",
	                      recheck_rc, recheck_err, "descriptor set");
	close(extra_drm);

	int status_alias = fcntl(proc_status_fd, F_DUPFD_CLOEXEC, 64);
	snprintf(unexpected_msg, sizeof(unexpected_msg),
	         "unexpected retained descriptor %d", status_alias);
	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	if (status_alias < 0) {
		check("production-post-filter-recheck-rejects-proc-status-alias", false);
	} else {
		check_recheck_rejects("production-post-filter-recheck-rejects-proc-status-alias",
		                      recheck_rc, recheck_err, unexpected_msg);
		close(status_alias);
	}

	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_ok("production-post-filter-recheck-standin", recheck_rc,
	                 recheck_err);

	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino + 1,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-scan-dir-mismatch",
	                      recheck_rc, recheck_err, "changed identity");
	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       makedev(major(drm_st.st_rdev),
	                                               minor(drm_st.st_rdev) + 1u),
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-mismatch",
	                      recheck_rc, recheck_err, "changed identity");
	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino + 1,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-control-mismatch",
	                      recheck_rc, recheck_err, "changed identity");

	/*
	 * A standard stream closed after the snapshot must not silently
	 * disappear: close(deleted stdin) is allowed, then recheck fails closed.
	 */
	errno = 0;
	int close_stdin = close(STDIN_FILENO);
	check("allow-close-deleted-standard-stream", close_stdin == 0);
	recheck_err[0] = '\0';
	recheck_rc = confine_recheck_fd_policy(&policy,
	                                       drm_st.st_rdev,
	                                       control_st.st_dev,
	                                       control_st.st_ino,
	                                       proc_st.st_dev,
	                                       proc_st.st_ino,
	                                       &expected,
	                                       recheck_err, sizeof(recheck_err));
	check_recheck_rejects("production-post-filter-recheck-rejects-closed-stdio",
	                      recheck_rc, recheck_err, "changed after confinement");

	/*
	 * The serving socket slot 3 is pinned: close(3) is denied so the number
	 * cannot be freed and reused while the sendmsg grant is bound to it.
	 */
	errno = 0;
	int close_control = close(GVX_GPU_SOCKET_FD);
	check_denied("deny-close-control-socket-pinned", close_control, errno);

	/* proc_fd_dir stays pinned until process exit. */
	printf("selftest: %s\n", g_failures ? "FAIL" : "PASS");
	return g_failures ? 1 : 0;
}
