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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "confine.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__x86_64__)
#define WORKER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define WORKER_ARCH AUDIT_ARCH_AARCH64
#else
#error "unsupported Linux GPU renderer architecture"
#endif

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "seccomp argument byte order");

/*
 * Native Linux stat ABI checks for raw SYS_fstat. The kernel writes its own
 * struct stat layout into the supplied buffer, and these offsets match the
 * kernel UAPI on amd64 (arch/x86/include/asm/stat.h) and arm64
 * (include/uapi/asm-generic/stat.h). confine_fstat may pass glibc's struct
 * stat directly, so reject a layout mismatch at compile time rather than
 * misread identity fields.
 */
#if !defined(SYS_fstat)
#error "SYS_fstat is required for the Linux GPU renderer"
#elif defined(__x86_64__)
_Static_assert(sizeof(struct stat) == 144, "x86_64 native stat size");
_Static_assert(offsetof(struct stat, st_dev) == 0, "x86_64 st_dev offset");
_Static_assert(offsetof(struct stat, st_ino) == 8, "x86_64 st_ino offset");
_Static_assert(offsetof(struct stat, st_nlink) == 16, "x86_64 st_nlink offset");
_Static_assert(offsetof(struct stat, st_mode) == 24, "x86_64 st_mode offset");
_Static_assert(offsetof(struct stat, st_uid) == 28, "x86_64 st_uid offset");
_Static_assert(offsetof(struct stat, st_gid) == 32, "x86_64 st_gid offset");
_Static_assert(offsetof(struct stat, st_rdev) == 40, "x86_64 st_rdev offset");
_Static_assert(offsetof(struct stat, st_size) == 48, "x86_64 st_size offset");
_Static_assert(offsetof(struct stat, st_blksize) == 56, "x86_64 st_blksize offset");
_Static_assert(offsetof(struct stat, st_blocks) == 64, "x86_64 st_blocks offset");
_Static_assert(offsetof(struct stat, st_atim) == 72, "x86_64 st_atim offset");
_Static_assert(offsetof(struct stat, st_mtim) == 88, "x86_64 st_mtim offset");
_Static_assert(offsetof(struct stat, st_ctim) == 104, "x86_64 st_ctim offset");
#elif defined(__aarch64__)
_Static_assert(sizeof(struct stat) == 128, "arm64 native stat size");
_Static_assert(offsetof(struct stat, st_dev) == 0, "arm64 st_dev offset");
_Static_assert(offsetof(struct stat, st_ino) == 8, "arm64 st_ino offset");
_Static_assert(offsetof(struct stat, st_mode) == 16, "arm64 st_mode offset");
_Static_assert(offsetof(struct stat, st_nlink) == 20, "arm64 st_nlink offset");
_Static_assert(offsetof(struct stat, st_uid) == 24, "arm64 st_uid offset");
_Static_assert(offsetof(struct stat, st_gid) == 28, "arm64 st_gid offset");
_Static_assert(offsetof(struct stat, st_rdev) == 32, "arm64 st_rdev offset");
_Static_assert(offsetof(struct stat, st_size) == 48, "arm64 st_size offset");
_Static_assert(offsetof(struct stat, st_blksize) == 56, "arm64 st_blksize offset");
_Static_assert(offsetof(struct stat, st_blocks) == 64, "arm64 st_blocks offset");
_Static_assert(offsetof(struct stat, st_atim) == 72, "arm64 st_atim offset");
_Static_assert(offsetof(struct stat, st_mtim) == 88, "arm64 st_mtim offset");
_Static_assert(offsetof(struct stat, st_ctim) == 104, "arm64 st_ctim offset");
#endif

/*
 * Queries descriptor metadata with the allowlisted raw SYS_fstat syscall.
 * glibc's fstat() wrapper uses newfstatat(AT_EMPTY_PATH) on glibc 2.36, and
 * newfstatat is denied after confinement. The static asserts above verify the
 * native stat layout on each supported architecture so the kernel can fill
 * glibc's struct stat directly. Returns 0 or -1 with errno set.
 */
int confine_fstat(int fd, struct stat *st)
{
	return (int)syscall(SYS_fstat, fd, st);
}

/*
 * glibc's pthread_create uses exactly these legacy clone flags when kernel
 * clone3 is unavailable (clone3 returns ENOSYS above). confine.h rejects
 * musl and other libcs at compile time because they add different flags, such
 * as CLONE_DETACHED, which this rule does not accept.
 */
#define PTHREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | \
                       CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

/*
 * Bound for the dynamic allowlist program. Mesa/GBM/EGL retain a small number
 * of descriptors to the one selected render node; the scan and program are
 * capped so a pathological descriptor table cannot make the filter unbounded.
 */
#define CONFINE_PROG_MAX 512u

/*
 * Linux device majors for graphics-stack character devices. Major 226 carries
 * DRM primary (card), control, and render minors; the render range starts at
 * minor 128. The accel subsystem uses major 261. The worker's one-node
 * invariant allows only the selected render node, so any other descriptor on
 * either major is unexpected.
 */
#define CONFINE_DRM_MAJOR 226u
#define CONFINE_DRM_RENDER_MINOR 128u
#define CONFINE_DRM_ACCEL_MAJOR 261u

/*
 * Conventional character devices permitted on standard streams: /dev/null and
 * Linux tty majors. Using st_rdev keeps classification ioctl-free so the
 * post-TSYNC scan can run under the filter whose ioctl rule allows only
 * DRM-class requests. Other character devices are rejected on stdio and on
 * non-stdio descriptors.
 */
#define CONFINE_NULL_MAJOR 1u
#define CONFINE_NULL_MINOR 3u
#define CONFINE_TTY_CONSOLE_MAJOR 4u
#define CONFINE_TTY_MAJOR 5u
#define CONFINE_TTY_UNIX98_FIRST_MAJOR 136u
#define CONFINE_TTY_UNIX98_LAST_MAJOR 143u

bool confine_rdev_is_render_node(dev_t rdev)
{
	return major(rdev) == CONFINE_DRM_MAJOR &&
	       minor(rdev) >= CONFINE_DRM_RENDER_MINOR;
}

static bool confine_rdev_is_drm(dev_t rdev)
{
	unsigned int maj = major(rdev);
	return maj == CONFINE_DRM_MAJOR || maj == CONFINE_DRM_ACCEL_MAJOR;
}

enum confine_fd_class confine_classify_fd(mode_t mode, dev_t rdev,
                                           dev_t target_rdev)
{
	if (!S_ISCHR(mode)) {
		return CONFINE_FD_IGNORE;
	}
	if (rdev == target_rdev) {
		return CONFINE_FD_SELECTED_NODE;
	}
	if (confine_rdev_is_drm(rdev)) {
		return CONFINE_FD_UNEXPECTED_DRM;
	}
	return CONFINE_FD_IGNORE;
}

/*
 * Returns true for the explicit conventional character devices permitted on
 * standard streams: /dev/null and conventional Linux tty majors. This relies
 * on st_rdev only because isatty() issues a non-DRM ioctl, which is denied
 * after seccomp TSYNC.
 */
static bool confine_rdev_is_conventional_stdio_char(dev_t rdev)
{
	unsigned int maj = major(rdev);
	if (maj == CONFINE_NULL_MAJOR && minor(rdev) == CONFINE_NULL_MINOR) {
		return true;
	}
	return maj == CONFINE_TTY_CONSOLE_MAJOR || maj == CONFINE_TTY_MAJOR ||
	       (maj >= CONFINE_TTY_UNIX98_FIRST_MAJOR &&
	        maj <= CONFINE_TTY_UNIX98_LAST_MAJOR);
}

/*
 * Assigns one explicit role to an open descriptor at the serving boundary.
 * stdio covers only fds 0 to 2 with caller-supplied regular or FIFO streams,
 * /dev/null, or a conventional tty character device. control, proc scan, and
 * proc status match exact pinned descriptor numbers and types. Selected-device
 * covers any character device to the selected render node, including
 * duplicates and reopens. Everything else is unexpected, regardless of
 * close-on-exec flags: arbitrary retained files, devices, anonymous inodes,
 * sockets, directories, block devices, and other DRM or accel devices all fail
 * closed.
 */
enum confine_fd_role confine_classify_role(int fd, mode_t mode, dev_t rdev,
                                           dev_t target_rdev,
                                           int control_fd, int proc_fd_dir,
                                           int proc_status_fd)
{
	if (fd < 0) {
		return CONFINE_FD_ROLE_UNEXPECTED;
	}
	if (control_fd >= 0 && fd == control_fd) {
		return S_ISSOCK(mode) ? CONFINE_FD_ROLE_CONTROL
		                      : CONFINE_FD_ROLE_UNEXPECTED;
	}
	if (proc_fd_dir >= 0 && fd == proc_fd_dir) {
		return S_ISDIR(mode) ? CONFINE_FD_ROLE_PROC_SCAN
		                     : CONFINE_FD_ROLE_UNEXPECTED;
	}
	if (proc_status_fd >= 0 && fd == proc_status_fd) {
		return S_ISREG(mode) ? CONFINE_FD_ROLE_PROC_STATUS
		                     : CONFINE_FD_ROLE_UNEXPECTED;
	}
	if (S_ISCHR(mode) && rdev == target_rdev) {
		return CONFINE_FD_ROLE_SELECTED_NODE;
	}
	if (S_ISCHR(mode) && confine_rdev_is_drm(rdev)) {
		return CONFINE_FD_ROLE_UNEXPECTED;
	}
	if (fd <= STDERR_FILENO) {
		if (S_ISREG(mode) || S_ISFIFO(mode)) {
			return CONFINE_FD_ROLE_STDIO;
		}
		if (S_ISCHR(mode) &&
		    confine_rdev_is_conventional_stdio_char(rdev)) {
			return CONFINE_FD_ROLE_STDIO;
		}
		return CONFINE_FD_ROLE_UNEXPECTED;
	}
	return CONFINE_FD_ROLE_UNEXPECTED;
}

static void confine_identity_from_stat(const struct stat *st,
                                       struct confine_fd_identity *identity)
{
	identity->dev = st->st_dev;
	identity->ino = st->st_ino;
	identity->type = (mode_t)(st->st_mode & S_IFMT);
	identity->rdev = st->st_rdev;
}

static bool confine_identity_equal(const struct confine_fd_identity *a,
                                   const struct confine_fd_identity *b)
{
	return a->dev == b->dev && a->ino == b->ino && a->type == b->type &&
	       a->rdev == b->rdev;
}

static int confine_snapshot_add(struct confine_fd_snapshot *snapshot, int fd,
                                enum confine_fd_role role,
                                const struct stat *st,
                                char *err, size_t err_len)
{
	if (snapshot->count >= CONFINE_MAX_RETAINED_FDS) {
		snprintf(err, err_len,
		         "retained descriptor count exceeds bound %u",
		         CONFINE_MAX_RETAINED_FDS);
		return -1;
	}
	for (size_t i = 0; i < snapshot->count; i++) {
		if (snapshot->entries[i].fd == fd) {
			snprintf(err, err_len,
			         "duplicate retained descriptor %d in snapshot", fd);
			return -1;
		}
	}
	struct confine_retained_fd *entry = &snapshot->entries[snapshot->count++];
	entry->fd = fd;
	entry->role = role;
	confine_identity_from_stat(st, &entry->identity);
	return 0;
}

bool confine_fd_snapshots_equal(const struct confine_fd_snapshot *expected,
                                const struct confine_fd_snapshot *actual)
{
	if (expected == NULL || actual == NULL ||
	    expected->count > CONFINE_MAX_RETAINED_FDS ||
	    actual->count > CONFINE_MAX_RETAINED_FDS ||
	    expected->count != actual->count) {
		return false;
	}
	for (size_t i = 0; i < expected->count; i++) {
		const struct confine_retained_fd *want = &expected->entries[i];
		const struct confine_retained_fd *got = NULL;
		for (size_t j = 0; j < actual->count; j++) {
			if (actual->entries[j].fd == want->fd) {
				got = &actual->entries[j];
				break;
			}
		}
		if (got == NULL || got->role != want->role ||
		    !confine_identity_equal(&got->identity, &want->identity)) {
			return false;
		}
	}
	return true;
}

/* Linux getdents64 record layout on the supported 64-bit architectures. */
struct confine_linux_dirent64 {
	uint64_t d_ino;
	int64_t d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

/*
 * Enumerates /proc/self/fd through dir_fd and records every open descriptor
 * whose character-device rdev equals target_rdev: the selected render node fd
 * and any duplicates Mesa/GBM/EGL created with dup or by reopening the node.
 * With enforce_roles, every descriptor must have a permitted role and any
 * other descriptor fails closed; when roles is non-NULL, each permitted
 * descriptor's role and identity is also added to that bounded snapshot.
 * Without it, only unexpected DRM or accel character devices fail, preserving
 * the pre-initialization validation.
 *
 * Identity is st_rdev only. For a character device node, st_rdev is the kernel
 * device number (DRM major 226 plus the unique render minor), and the kernel
 * dispatches DRM ioctls through the device bound to the open file description.
 * Every duplicate or reopen of the same render node shares that rdev. st_ino
 * is not required: the same device can be reached through devtmpfs,
 * /proc/self/fd, or bind mounts with different filesystem inode numbers, while
 * rdev remains the stable ioctl authorization identity.
 *
 * dir_fd must be an open /proc/self/fd directory descriptor; production opens
 * it before seccomp because open/openat are denied afterward. The filter
 * allows getdents64 only on that pinned descriptor number, so the post-TSYNC
 * recheck can re-read it without granting directory reads elsewhere. Returns 0
 * on success. Fails if /proc/self/fd cannot be enumerated, the result exceeds
 * cap, or an unexpected descriptor is present. A single EBADF means a
 * concurrent thread closed that descriptor during the scan; it is skipped.
 */
static int confine_scan_dir_fds(int dir_fd, dev_t target_rdev,
                                bool enforce_roles, int control_fd,
                                int proc_status_fd,
                                struct confine_fd_snapshot *roles,
                                int *fds, size_t cap, size_t *out_count,
                                char *err, size_t err_len)
{
	*out_count = 0;
	if (dir_fd < 0) {
		snprintf(err, err_len, "invalid /proc/self/fd directory descriptor %d",
		         dir_fd);
		return -1;
	}
	if (lseek(dir_fd, 0, SEEK_SET) < 0) {
		snprintf(err, err_len, "lseek(/proc/self/fd): %s", strerror(errno));
		return -1;
	}

	char buf[4096];
	while (1) {
		long n = syscall(SYS_getdents64, dir_fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			snprintf(err, err_len, "getdents64(/proc/self/fd): %s",
			         strerror(errno));
			return -1;
		}
		if (n == 0) {
			break;
		}

		size_t pos = 0;
		while (pos < (size_t)n) {
			if ((size_t)n - pos < offsetof(struct confine_linux_dirent64, d_name)) {
				snprintf(err, err_len, "malformed /proc/self/fd entry");
				return -1;
			}
			const struct confine_linux_dirent64 *d =
				(const struct confine_linux_dirent64 *)(buf + pos);
			if (d->d_reclen == 0 || d->d_reclen > (size_t)n - pos) {
				snprintf(err, err_len, "malformed /proc/self/fd entry length");
				return -1;
			}
			size_t name_max = d->d_reclen -
			                  offsetof(struct confine_linux_dirent64, d_name);
			size_t name_len = strnlen(d->d_name, name_max);
			if (name_len == name_max) {
				snprintf(err, err_len, "unterminated /proc/self/fd entry");
				return -1;
			}

			const char *name = d->d_name;
			size_t reclen = d->d_reclen;
			pos += reclen;

			if (name[0] == '\0' || name[0] == '.') {
				continue; /* "." and ".." */
			}
			bool numeric = true;
			for (const char *c = name; *c != '\0'; c++) {
				if (*c < '0' || *c > '9') {
					numeric = false;
					break;
				}
			}
			if (!numeric) {
				continue;
			}

			errno = 0;
			char *end = NULL;
			long value = strtol(name, &end, 10);
			if (errno != 0 || end == name || *end != '\0' ||
			    value < 0 || value > INT_MAX) {
				snprintf(err, err_len, "invalid /proc/self/fd entry %s", name);
				return -1;
			}
			int fd = (int)value;
			struct stat st;
			if (confine_fstat(fd, &st) != 0) {
				if (errno == EBADF) {
					continue; /* closed by another thread during the scan */
				}
				snprintf(err, err_len, "fstat(/proc/self/fd/%s): %s",
				         name, strerror(errno));
				return -1;
			}

			enum confine_fd_class fd_class = CONFINE_FD_IGNORE;
			if (enforce_roles) {
				enum confine_fd_role role = confine_classify_role(
				    fd, st.st_mode, st.st_rdev, target_rdev,
				    control_fd, dir_fd, proc_status_fd);
				if (role == CONFINE_FD_ROLE_UNEXPECTED) {
					if (S_ISCHR(st.st_mode) &&
					    confine_rdev_is_drm(st.st_rdev)) {
						snprintf(err, err_len,
						         "unexpected DRM device descriptor %d (device %u:%u; selected render node %u:%u)",
						         fd, major(st.st_rdev),
						         minor(st.st_rdev),
						         major(target_rdev),
						         minor(target_rdev));
					} else {
						snprintf(err, err_len,
						         "unexpected retained descriptor %d (type 0%o, device %u:%u)",
						         fd,
						         (unsigned)(st.st_mode & S_IFMT),
						         major(st.st_rdev),
						         minor(st.st_rdev));
					}
					return -1;
				}
				if (roles != NULL &&
				    confine_snapshot_add(roles, fd, role, &st,
				                         err, err_len) != 0) {
					return -1;
				}
				if (role == CONFINE_FD_ROLE_SELECTED_NODE) {
					fd_class = CONFINE_FD_SELECTED_NODE;
				}
			} else {
				fd_class = confine_classify_fd(st.st_mode, st.st_rdev,
				                               target_rdev);
			}

			switch (fd_class) {
			case CONFINE_FD_SELECTED_NODE:
				if (*out_count >= cap) {
					snprintf(err, err_len,
					         "render node descriptor count exceeds bound %zu", cap);
					return -1;
				}
				fds[(*out_count)++] = fd;
				break;
			case CONFINE_FD_UNEXPECTED_DRM:
				snprintf(err, err_len,
				         "unexpected DRM device descriptor %d (device %u:%u; selected render node %u:%u)",
				         fd, major(st.st_rdev), minor(st.st_rdev),
				         major(target_rdev), minor(target_rdev));
				return -1;
			case CONFINE_FD_IGNORE:
				break;
			}
		}
	}
	return 0;
}

int confine_validate_render_node_fds(int render_fd, char *err, size_t err_len)
{
	if (err == NULL || err_len == 0) {
		return -1;
	}
	if (render_fd < 0) {
		snprintf(err, err_len, "render node descriptor %d is unavailable", render_fd);
		return -1;
	}
	struct stat selected;
	if (confine_fstat(render_fd, &selected) != 0) {
		snprintf(err, err_len, "stat render node descriptor %d: %s",
		         render_fd, strerror(errno));
		return -1;
	}
	if (!S_ISCHR(selected.st_mode) ||
	    !confine_rdev_is_render_node(selected.st_rdev)) {
		snprintf(err, err_len,
		         "descriptor %d is not a DRM render node (device %u:%u)",
		         render_fd, major(selected.st_rdev), minor(selected.st_rdev));
		return -1;
	}

	int dir_fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dir_fd < 0) {
		snprintf(err, err_len, "open(/proc/self/fd): %s", strerror(errno));
		return -1;
	}
	int drm_fds[CONFINE_MAX_DRM_FDS];
	size_t drm_count = 0;
	int rc = confine_scan_dir_fds(dir_fd, selected.st_rdev, false, -1, -1,
	                              NULL, drm_fds, CONFINE_MAX_DRM_FDS,
	                              &drm_count, err, err_len);
	int close_err = errno;
	if (close(dir_fd) != 0 && rc == 0) {
		snprintf(err, err_len, "close(/proc/self/fd): %s", strerror(errno));
		rc = -1;
	}
	errno = close_err;
	if (rc != 0) {
		return -1;
	}
	if (drm_count == 0) {
		snprintf(err, err_len,
		         "no open descriptors match selected render node rdev %llu",
		         (unsigned long long)selected.st_rdev);
		return -1;
	}
	return 0;
}

int confine_disable_dumps(char *err, size_t err_len)
{
	const struct rlimit zero = { 0, 0 };
	if (setrlimit(RLIMIT_CORE, &zero) != 0) {
		snprintf(err, err_len, "setrlimit(RLIMIT_CORE): %s", strerror(errno));
		return -1;
	}
	if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
		snprintf(err, err_len, "prctl(PR_SET_DUMPABLE): %s", strerror(errno));
		return -1;
	}
	return 0;
}

static int confine_validate_policy(const struct confine_fd_policy *policy,
                                   char *err, size_t err_len)
{
	if (policy == NULL || err == NULL || err_len == 0) {
		return -1;
	}
	const int *drm = policy->drm_fds;
	size_t ndrm = policy->drm_fd_count;
	int ctl = policy->control_fd;
	int proc_dir = policy->proc_fd_dir;
	int proc_status = policy->proc_status_fd;

	if ((ndrm > 0 && drm == NULL) || ndrm > CONFINE_MAX_DRM_FDS ||
	    ctl < -1 || proc_dir < 0 || proc_status < 0) {
		snprintf(err, err_len, "invalid fd policy");
		return -1;
	}
	for (size_t i = 0; i < ndrm; i++) {
		if (drm[i] < 0) {
			snprintf(err, err_len, "invalid protected fd %d", drm[i]);
			return -1;
		}
		if (drm[i] == proc_dir || drm[i] == proc_status ||
		    (ctl >= 0 && drm[i] == ctl)) {
			snprintf(err, err_len, "duplicate protected fd %d", drm[i]);
			return -1;
		}
		for (size_t j = 0; j < i; j++) {
			if (drm[j] == drm[i]) {
				snprintf(err, err_len, "duplicate protected fd %d", drm[i]);
				return -1;
			}
		}
	}
	if (ctl >= 0 && (ctl == proc_dir || ctl == proc_status)) {
		snprintf(err, err_len, "duplicate protected fd %d", ctl);
		return -1;
	}
	if (proc_dir == proc_status) {
		snprintf(err, err_len, "duplicate protected fd %d", proc_dir);
		return -1;
	}
	return 0;
}

/*
 * Records the expected roles and identities for the policy descriptors and
 * the caller-supplied standard streams. Standard streams are only inspected
 * on fds 0 to 2: a closed stream stays absent, while a deleted stream retains
 * its open-file identity and remains valid. Other retained descriptors are
 * deliberately not added here; production's full pre-TSYNC scan rejects any
 * unexpected descriptor before this snapshot is taken.
 */
int confine_snapshot_fd_roles(const struct confine_fd_policy *policy,
                              dev_t target_rdev,
                              struct confine_fd_snapshot *out,
                              char *err, size_t err_len)
{
	if (out == NULL) {
		if (err != NULL && err_len > 0) {
			snprintf(err, err_len, "missing retained descriptor snapshot");
		}
		return -1;
	}
	if (confine_validate_policy(policy, err, err_len) != 0) {
		return -1;
	}
	memset(out, 0, sizeof(*out));

	for (int fd = 0; fd <= STDERR_FILENO; fd++) {
		struct stat st;
		errno = 0;
		if (confine_fstat(fd, &st) != 0) {
			if (errno == EBADF) {
				continue; /* closed standard stream stays absent */
			}
			snprintf(err, err_len, "fstat(standard stream %d): %s",
			         fd, strerror(errno));
			return -1;
		}
		enum confine_fd_role role = confine_classify_role(
		    fd, st.st_mode, st.st_rdev, target_rdev,
		    policy->control_fd, policy->proc_fd_dir,
		    policy->proc_status_fd);
		if (role == CONFINE_FD_ROLE_UNEXPECTED) {
			snprintf(err, err_len,
			         "unexpected standard stream descriptor %d (type 0%o, device %u:%u)",
			         fd, (unsigned)(st.st_mode & S_IFMT),
			         major(st.st_rdev), minor(st.st_rdev));
			return -1;
		}
		if (role != CONFINE_FD_ROLE_STDIO) {
			continue; /* exact policy roles are recorded below */
		}
		if (confine_snapshot_add(out, fd, role, &st, err, err_len) != 0) {
			return -1;
		}
	}

	if (policy->control_fd >= 0) {
		struct stat st;
		int fd = policy->control_fd;
		if (confine_fstat(fd, &st) != 0) {
			snprintf(err, err_len,
			         "serving socket descriptor %d is unavailable: %s",
			         fd, strerror(errno));
			return -1;
		}
		enum confine_fd_role role = confine_classify_role(
		    fd, st.st_mode, st.st_rdev, target_rdev,
		    policy->control_fd, policy->proc_fd_dir,
		    policy->proc_status_fd);
		if (role != CONFINE_FD_ROLE_CONTROL) {
			snprintf(err, err_len,
			         "serving socket descriptor %d is unavailable", fd);
			return -1;
		}
		if (confine_snapshot_add(out, fd, role, &st, err, err_len) != 0) {
			return -1;
		}
	}

	{
		struct stat st;
		int fd = policy->proc_fd_dir;
		if (confine_fstat(fd, &st) != 0) {
			snprintf(err, err_len,
			         "proc fd directory descriptor %d is unavailable: %s",
			         fd, strerror(errno));
			return -1;
		}
		enum confine_fd_role role = confine_classify_role(
		    fd, st.st_mode, st.st_rdev, target_rdev,
		    policy->control_fd, policy->proc_fd_dir,
		    policy->proc_status_fd);
		if (role != CONFINE_FD_ROLE_PROC_SCAN) {
			snprintf(err, err_len,
			         "proc fd directory descriptor %d is not a directory",
			         fd);
			return -1;
		}
		if (confine_snapshot_add(out, fd, role, &st, err, err_len) != 0) {
			return -1;
		}
	}

	{
		struct stat st;
		int fd = policy->proc_status_fd;
		if (confine_fstat(fd, &st) != 0) {
			snprintf(err, err_len,
			         "proc status descriptor %d is unavailable: %s",
			         fd, strerror(errno));
			return -1;
		}
		enum confine_fd_role role = confine_classify_role(
		    fd, st.st_mode, st.st_rdev, target_rdev,
		    policy->control_fd, policy->proc_fd_dir,
		    policy->proc_status_fd);
		if (role != CONFINE_FD_ROLE_PROC_STATUS) {
			snprintf(err, err_len,
			         "proc status descriptor %d is not a regular file",
			         fd);
			return -1;
		}
		if (confine_snapshot_add(out, fd, role, &st, err, err_len) != 0) {
			return -1;
		}
	}

	for (size_t i = 0; i < policy->drm_fd_count; i++) {
		struct stat st;
		int fd = policy->drm_fds[i];
		if (confine_fstat(fd, &st) != 0) {
			snprintf(err, err_len,
			         "render node descriptor %d is unavailable: %s",
			         fd, strerror(errno));
			return -1;
		}
		enum confine_fd_role role = confine_classify_role(
		    fd, st.st_mode, st.st_rdev, target_rdev,
		    policy->control_fd, policy->proc_fd_dir,
		    policy->proc_status_fd);
		if (role != CONFINE_FD_ROLE_SELECTED_NODE) {
			snprintf(err, err_len,
			         "render node descriptor %d is not the selected node",
			         fd);
			return -1;
		}
		if (confine_snapshot_add(out, fd, role, &st, err, err_len) != 0) {
			return -1;
		}
	}
	return 0;
}

struct bpf_buf {
	struct sock_filter *insn;
	size_t cap;
	size_t len;
	int overflow;
};

static void bpf_emit(struct bpf_buf *b, uint16_t code, uint32_t k,
                     uint8_t jt, uint8_t jf)
{
	if (b->len >= b->cap) {
		b->overflow = 1;
		return;
	}
	b->insn[b->len].code = code;
	b->insn[b->len].jt = jt;
	b->insn[b->len].jf = jf;
	b->insn[b->len].k = k;
	b->len++;
}

static void bpf_stmt(struct bpf_buf *b, uint16_t code, uint32_t k)
{
	bpf_emit(b, code, k, 0, 0);
}

/* EQ(nr, jt=0, jf=1): a matching syscall falls through to ALLOW, a mismatch
 * skips that ALLOW and continues the dispatch chain. */
static void bpf_allow_sys(struct bpf_buf *b, int nr)
{
	bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1);
	bpf_stmt(b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
}

/*
 * Factored prevalidated fd-policy boundary. Builds the bounded dynamic
 * allowlist for the exact descriptor numbers in policy and installs it with
 * SECCOMP_SET_MODE_FILTER | TSYNC after setting NO_NEW_PRIVS. Production
 * confine_apply enumerates and fstat-validates the selected node descriptors;
 * the GPU-free selftest calls this directly with stand-in fds.
 *
 * The filter is a strict allowlist whose terminal action is EPERM. DRM-class
 * ioctls reach the kernel only on the enumerated node fds. close is denied on
 * those fds, the pinned serving socket, the pinned /proc/self/fd directory,
 * and the pinned /proc/self/status file, while close of any other fd is
 * allowed. getdents64 is allowed only on the pinned directory descriptor
 * number. dup2, dup3, close_range, and plain dup
 * have no allow rule and stay on the default EPERM path; fcntl F_DUPFD may
 * create a new descriptor number, but that number is absent from the fixed
 * DRM, directory, and status sets and gains no grant.
 */
int confine_install_fd_policy(const struct confine_fd_policy *policy,
                              char *err, size_t err_len)
{
	if (confine_validate_policy(policy, err, err_len) != 0) {
		return -1;
	}

	const int *drm = policy->drm_fds;
	size_t ndrm = policy->drm_fd_count;
	int ctl = policy->control_fd;
	int proc_dir = policy->proc_fd_dir;
	int proc_status = policy->proc_status_fd;

	/* Unprivileged seccomp requires NO_NEW_PRIVS; idempotent in production. */
	if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
		snprintf(err, err_len, "prctl(PR_SET_NO_NEW_PRIVS): %s", strerror(errno));
		return -1;
	}

	struct sock_filter prog[CONFINE_PROG_MAX];
	struct bpf_buf b = {
		.insn = prog,
		.cap = CONFINE_PROG_MAX,
		.len = 0,
		.overflow = 0,
	};

	/* Architecture guard. */
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, WORKER_ARCH, 1, 0);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

	/* Unconditional allowlist. close is handled per-fd below. */
	bpf_allow_sys(&b, SYS_read);
	bpf_allow_sys(&b, SYS_write);
	bpf_allow_sys(&b, SYS_readv);
	bpf_allow_sys(&b, SYS_writev);
	/*
	 * fstat is unconditional because post-confinement identity checks call
	 * raw SYS_fstat through confine_fstat. glibc's fstat() wrapper may issue
	 * newfstatat(AT_EMPTY_PATH), which stays on the default-deny path.
	 */
	bpf_allow_sys(&b, SYS_fstat);
	bpf_allow_sys(&b, SYS_lseek);
	bpf_allow_sys(&b, SYS_ftruncate);
	bpf_allow_sys(&b, SYS_memfd_create);
	bpf_allow_sys(&b, SYS_mmap);
	bpf_allow_sys(&b, SYS_munmap);
	bpf_allow_sys(&b, SYS_mremap);
	bpf_allow_sys(&b, SYS_mprotect);
	bpf_allow_sys(&b, SYS_madvise);
	bpf_allow_sys(&b, SYS_brk);
	bpf_allow_sys(&b, SYS_ppoll);
#ifdef SYS_poll
	bpf_allow_sys(&b, SYS_poll);
#endif
	bpf_allow_sys(&b, SYS_eventfd2);
	bpf_allow_sys(&b, SYS_futex);
	bpf_allow_sys(&b, SYS_set_robust_list);
#ifdef SYS_rseq
	bpf_allow_sys(&b, SYS_rseq);
#endif
	bpf_allow_sys(&b, SYS_rt_sigaction);
	bpf_allow_sys(&b, SYS_rt_sigprocmask);
	bpf_allow_sys(&b, SYS_rt_sigreturn);
	bpf_allow_sys(&b, SYS_sigaltstack);
	bpf_allow_sys(&b, SYS_clock_gettime);
	bpf_allow_sys(&b, SYS_clock_nanosleep);
	bpf_allow_sys(&b, SYS_nanosleep);
	bpf_allow_sys(&b, SYS_getrusage);
	bpf_allow_sys(&b, SYS_getrandom);
	bpf_allow_sys(&b, SYS_getpid);
	bpf_allow_sys(&b, SYS_gettid);
	bpf_allow_sys(&b, SYS_sched_getaffinity);
	bpf_allow_sys(&b, SYS_sched_yield);
	bpf_allow_sys(&b, SYS_exit);
	bpf_allow_sys(&b, SYS_exit_group);

	/*
	 * close: deny on the protected DRM slots, the pinned serving socket, the
	 * pinned /proc/self/fd directory, and the pinned /proc/self/status file,
	 * allow on every other descriptor. Denying close on the protected numbers
	 * keeps them assigned to their authorized file descriptions for the
	 * filter lifetime, so a slot can never be closed and reused under a
	 * standing grant.
	 */
	size_t nprotected = ndrm + (ctl >= 0 ? 1u : 0u) + 2u;
	size_t close_body = 1u + 2u * nprotected + 1u; /* LOAD fd, P*(EQ,ERR), ALLOW */
	if (close_body > 255u) {
		snprintf(err, err_len, "close filter body too large: %zu", close_body);
		return -1;
	}
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_close, 0, (uint8_t)close_body);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	for (size_t i = 0; i < ndrm; i++) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)drm[i], 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	}
	if (ctl >= 0) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ctl, 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	}
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)proc_dir, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)proc_status, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

	/* getdents64: only on the pinned /proc/self/fd directory descriptor. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_getdents64, 0, 4);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)proc_dir, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	/* sendmsg: only on the pinned inherited serving socket. */
	if (ctl >= 0) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_sendmsg, 0, 4);
		bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ctl, 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	}

	/*
	 * ioctl: a non-DRM request is always EPERM and never reaches the kernel.
	 * A DRM-class ('d') request is allowed only when its fd is one of the
	 * exact enumerated node descriptors; any other fd gets EPERM.
	 */
	size_t ioctl_body = 6u + 2u * ndrm;
	if (ioctl_body > 255u) {
		snprintf(err, err_len, "ioctl filter body too large: %zu", ioctl_body);
		return -1;
	}
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, (uint8_t)ioctl_body);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
	bpf_stmt(&b, BPF_ALU | BPF_AND | BPF_K, _IOC_TYPEMASK << _IOC_TYPESHIFT);
	/* DRM type: skip the not-DRM ERR to the fd check; otherwise fall to ERR. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
	         (uint32_t)('d' << _IOC_TYPESHIFT), 1, 0);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	for (size_t i = 0; i < ndrm; i++) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)drm[i], 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	}
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	/* fcntl: only the descriptor flags/seals the worker uses. */
	static const uint32_t fcntl_cmds[] = {
		F_GETFD, F_SETFD, F_GETFL, F_SETFL,
		F_DUPFD, F_DUPFD_CLOEXEC, F_GET_SEALS, F_ADD_SEALS,
	};
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_fcntl, 0, 18);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
	for (size_t i = 0; i < sizeof(fcntl_cmds) / sizeof(fcntl_cmds[0]); i++) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, fcntl_cmds[i], 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	}
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

#ifdef SYS_clone3
	/* glibc retries pthread_create with clone when clone3 is unavailable. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#endif

	/* clone: allow only the CLONE_THREAD flag set used by pthread_create. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 6);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS,
	         offsetof(struct seccomp_data, args[0]) + sizeof(uint32_t));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)PTHREAD_FLAGS, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	/* Terminal default: any syscall not matched above is denied. */
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	if (b.overflow) {
		snprintf(err, err_len, "seccomp program exceeds %u instructions",
		         CONFINE_PROG_MAX);
		return -1;
	}

	struct sock_fprog program = {
		.len = (unsigned short)b.len,
		.filter = prog,
	};
	long rc = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
	                  SECCOMP_FILTER_FLAG_TSYNC, &program);
	if (rc < 0) {
		snprintf(err, err_len, "seccomp(TSYNC): %s", strerror(errno));
		return -1;
	}
	if (rc > 0) {
		snprintf(err, err_len, "seccomp(TSYNC): could not confine thread %ld", rc);
		return -1;
	}
	return 0;
}

/*
 * Returns true when two descriptor sets contain the same unique numbers.
 * Both production sets are bounded by CONFINE_MAX_DRM_FDS and validated free
 * of duplicates, so pairwise membership is sufficient and allocation-free.
 */
static bool confine_fd_sets_equal(const int *a, size_t a_count,
                                  const int *b, size_t b_count)
{
	if (a_count != b_count) {
		return false;
	}
	for (size_t i = 0; i < a_count; i++) {
		bool found = false;
		for (size_t j = 0; j < b_count; j++) {
			if (a[i] == b[j]) {
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	return true;
}

/*
 * Production post-TSYNC recheck. TSYNC has confined every Mesa thread and the
 * filter denies close and dup2/dup3/close_range on the protected numbers, so
 * the granted descriptors cannot change identity from here on. Recheck the
 * pinned /proc/self/fd directory identity, each granted descriptor, and the
 * serving socket. Re-enumerate /proc/self/fd through the pinned directory
 * before reading guest requests: every descriptor must still have a permitted
 * role, the retained selected-node set must exactly equal the granted set, and
 * the full role/identity snapshot must equal the one taken before TSYNC. A
 * closed standard stream must remain absent. Any mismatch or unexpected
 * descriptor means a pre-lock thread changed the retained state during or
 * after the scan, so fail closed instead of serving with a stale or unexpected
 * grant.
 */
int confine_recheck_fd_policy(const struct confine_fd_policy *policy,
                              dev_t target_rdev,
                              dev_t control_dev,
                              ino_t control_ino,
                              dev_t proc_dir_dev,
                              ino_t proc_dir_ino,
                              const struct confine_fd_snapshot *expected,
                              char *err, size_t err_len)
{
	if (expected == NULL || expected->count > CONFINE_MAX_RETAINED_FDS) {
		if (err != NULL && err_len > 0) {
			snprintf(err, err_len, "invalid retained descriptor snapshot");
		}
		return -1;
	}
	if (confine_validate_policy(policy, err, err_len) != 0) {
		return -1;
	}

	struct stat scan_dir;
	if (confine_fstat(policy->proc_fd_dir, &scan_dir) != 0) {
		snprintf(err, err_len,
		         "fstat proc fd directory descriptor %d after confinement: %s",
		         policy->proc_fd_dir, strerror(errno));
		return -1;
	}
	if (!S_ISDIR(scan_dir.st_mode) ||
	    scan_dir.st_dev != proc_dir_dev ||
	    scan_dir.st_ino != proc_dir_ino) {
		snprintf(err, err_len,
		         "proc fd directory descriptor %d changed identity after confinement",
		         policy->proc_fd_dir);
		return -1;
	}

	for (size_t i = 0; i < policy->drm_fd_count; i++) {
		struct stat retained;
		int fd = policy->drm_fds[i];
		if (fd < 0) {
			snprintf(err, err_len,
			         "render node descriptor %d changed identity after confinement",
			         fd);
			return -1;
		}
		if (confine_fstat(fd, &retained) != 0) {
			snprintf(err, err_len,
			         "fstat render node descriptor %d after confinement: %s",
			         fd, strerror(errno));
			return -1;
		}
		if (!S_ISCHR(retained.st_mode) ||
		    retained.st_rdev != target_rdev) {
			snprintf(err, err_len,
			         "render node descriptor %d changed identity after confinement",
			         fd);
			return -1;
		}
	}

	int retained_fds[CONFINE_MAX_DRM_FDS];
	size_t retained_count = 0;
	struct confine_fd_snapshot actual;
	memset(&actual, 0, sizeof(actual));
	if (confine_scan_dir_fds(policy->proc_fd_dir, target_rdev, true,
	                         policy->control_fd, policy->proc_status_fd,
	                         &actual, retained_fds, CONFINE_MAX_DRM_FDS,
	                         &retained_count, err, err_len) != 0) {
		return -1;
	}
	if (!confine_fd_sets_equal(retained_fds, retained_count,
	                           policy->drm_fds, policy->drm_fd_count)) {
		snprintf(err, err_len,
		         "retained render node descriptor set (%zu descriptors) does not match granted set (%zu descriptors) after confinement",
		         retained_count, policy->drm_fd_count);
		return -1;
	}
	if (!confine_fd_snapshots_equal(expected, &actual)) {
		snprintf(err, err_len,
		         "retained descriptor roles or identities changed after confinement");
		return -1;
	}

	if (policy->control_fd >= 0) {
		struct stat retained;
		if (confine_fstat(policy->control_fd, &retained) != 0) {
			snprintf(err, err_len,
			         "fstat serving socket descriptor %d after confinement: %s",
			         policy->control_fd, strerror(errno));
			return -1;
		}
		if (!S_ISSOCK(retained.st_mode) ||
		    retained.st_dev != control_dev ||
		    retained.st_ino != control_ino) {
			snprintf(err, err_len,
			         "serving socket descriptor %d changed identity after confinement",
			         policy->control_fd);
			return -1;
		}
	}
	return 0;
}

/*
 * Production entry point, called after EGL/GBM and virglrenderer init and
 * before the worker reads guest requests. Disables dumps, identifies the
 * selected render node from the validated g_drm_fd, assigns a permitted role
 * to every retained descriptor, rejects unexpected descriptors and unexpected
 * DRM/accel devices, enumerates every descriptor to the selected node,
 * installs the dynamic allowlist, and rechecks the retained roles and exact
 * selected descriptor set under the filter. The pinned /proc/self/fd
 * directory and /proc/self/status file stay open until worker exit. A failure
 * exits the renderer rather than serving unconfined.
 */
int confine_apply(int drm_fd, int control_fd, int *proc_status_fd_out,
                  char *err, size_t err_len)
{
	if (proc_status_fd_out != NULL) {
		*proc_status_fd_out = -1;
	}
	if (confine_disable_dumps(err, err_len) != 0) {
		return -1;
	}

	struct stat control;
	memset(&control, 0, sizeof(control));
	if (control_fd >= 0 &&
	    (confine_fstat(control_fd, &control) != 0 || !S_ISSOCK(control.st_mode))) {
		snprintf(err, err_len, "serving socket descriptor %d is unavailable",
		         control_fd);
		return -1;
	}

	struct stat selected;
	if (drm_fd < 0 || confine_fstat(drm_fd, &selected) != 0 ||
	    !S_ISCHR(selected.st_mode) ||
	    !confine_rdev_is_render_node(selected.st_rdev)) {
		snprintf(err, err_len, "selected render node fd %d is unavailable", drm_fd);
		return -1;
	}
	dev_t target_rdev = selected.st_rdev;

	/*
	 * Open /proc/self/fd before installing the filter and retain it until
	 * worker exit. The filter denies open/openat and allows getdents64 only
	 * on this pinned descriptor number, so the post-TSYNC recheck can
	 * re-read it without adding an open or directory-read grant elsewhere.
	 */
	int proc_fd_dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (proc_fd_dir < 0) {
		snprintf(err, err_len, "open(/proc/self/fd): %s", strerror(errno));
		return -1;
	}
	struct stat proc_dir;
	if (confine_fstat(proc_fd_dir, &proc_dir) != 0) {
		snprintf(err, err_len, "fstat(/proc/self/fd): %s", strerror(errno));
		(void)close(proc_fd_dir);
		return -1;
	}
	if (!S_ISDIR(proc_dir.st_mode)) {
		snprintf(err, err_len, "open(/proc/self/fd) is not a directory");
		(void)close(proc_fd_dir);
		return -1;
	}

	/*
	 * Open /proc/self/status before installing the filter and pin it for the
	 * memory watchdog. VmHWM resets on exec, so it measures the worker image
	 * rather than the launcher's pre-exec peak.
	 */
	int proc_status_fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (proc_status_fd < 0) {
		snprintf(err, err_len, "open(/proc/self/status): %s", strerror(errno));
		(void)close(proc_fd_dir);
		return -1;
	}
	struct stat proc_status;
	if (confine_fstat(proc_status_fd, &proc_status) != 0) {
		snprintf(err, err_len, "fstat(/proc/self/status): %s",
		         strerror(errno));
		(void)close(proc_status_fd);
		(void)close(proc_fd_dir);
		return -1;
	}
	if (!S_ISREG(proc_status.st_mode)) {
		snprintf(err, err_len, "open(/proc/self/status) is not a regular file");
		(void)close(proc_status_fd);
		(void)close(proc_fd_dir);
		return -1;
	}

	int drm_fds[CONFINE_MAX_DRM_FDS];
	size_t drm_count = 0;
	if (confine_scan_dir_fds(proc_fd_dir, target_rdev, true, control_fd,
	                         proc_status_fd, NULL, drm_fds,
	                         CONFINE_MAX_DRM_FDS, &drm_count,
	                         err, err_len) != 0) {
		(void)close(proc_status_fd);
		(void)close(proc_fd_dir);
		return -1;
	}
	if (drm_count == 0) {
		snprintf(err, err_len,
		         "no open descriptors match selected render node rdev %llu",
		         (unsigned long long)target_rdev);
		(void)close(proc_status_fd);
		(void)close(proc_fd_dir);
		return -1;
	}

	struct confine_fd_policy policy = {
		.drm_fds = drm_fds,
		.drm_fd_count = drm_count,
		.control_fd = control_fd,
		.proc_fd_dir = proc_fd_dir,
		.proc_status_fd = proc_status_fd,
	};
	struct confine_fd_snapshot expected;
	if (confine_snapshot_fd_roles(&policy, target_rdev, &expected,
	                              err, err_len) != 0) {
		(void)close(proc_status_fd);
		(void)close(proc_fd_dir);
		return -1;
	}
	if (confine_install_fd_policy(&policy, err, err_len) != 0) {
		(void)close(proc_status_fd);
		(void)close(proc_fd_dir);
		return -1;
	}

	/*
	 * Retain proc_fd_dir and proc_status_fd until worker exit. The installed
	 * filter denies close on both slots, so the directory and memory metric
	 * file remain pinned while the worker serves guest requests.
	 */
	if (confine_recheck_fd_policy(&policy, target_rdev,
	                              control.st_dev, control.st_ino,
	                              proc_dir.st_dev, proc_dir.st_ino,
	                              &expected, err, err_len) != 0) {
		return -1;
	}
	if (proc_status_fd_out != NULL) {
		*proc_status_fd_out = proc_status_fd;
	}
	return 0;
}
