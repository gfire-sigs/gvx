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

#ifndef GVX_GPU_CONFINE_H
#define GVX_GPU_CONFINE_H

#include <stddef.h>
#include <sys/stat.h>

/*
 * Queries descriptor metadata within the confinement boundary. On Linux,
 * libc's fstat() may dispatch to newfstatat(AT_EMPTY_PATH), which the seccomp
 * filter denies, so this uses the allowlisted raw SYS_fstat syscall with
 * compile-time native stat ABI checks. On macOS it forwards to fstat().
 * Returns 0 or -1 with errno set.
 */
int confine_fstat(int fd, struct stat *st);

#if defined(__linux__)
#include <stdbool.h>
#include <sys/types.h>
#include <features.h>

/*
 * The Linux worker's thread-creation rule matches glibc's clone fallback.
 * Musl and other libcs use different pthread flag sets and are not verified
 * under this filter, so reject them at compile time rather than producing a
 * worker that cannot start its watchdog after confinement.
 */
#if !defined(__GLIBC__)
#error "gvx-gpu-renderer Linux worker requires glibc; other libcs are unsupported"
#endif

/*
 * Installs confinement after EGL initialization and pins the /proc/self/status
 * memory metric descriptor. Pass -1 for no serving socket. On success,
 * proc_status_fd_out receives the retained status descriptor for the watchdog;
 * it may be NULL when the caller does not need it.
 */
int confine_apply(int render_fd, int control_fd, int *proc_status_fd_out,
                  char *err, size_t err_len);

/*
 * Reads the selected render node descriptor and rejects startup when any
 * other descriptor in /proc/self/fd refers to a DRM or accel character device.
 * Used after EGL/GBM initialization; confine_apply repeats the scan with full
 * descriptor roles before and after installing the seccomp filter. Returns 0
 * or -1 with a message in err.
 */
int confine_validate_render_node_fds(int render_fd, char *err, size_t err_len);

/*
 * Classification used by the Linux descriptor scan. DRM device nodes on major
 * 226 include primary (card), control, and render minors; accel devices use
 * major 261. The worker's one-node policy rejects every DRM/accel descriptor
 * except the selected render node. Exposed so the GPU-free selftest can cover
 * the render, primary, and accel device-number cases without a GPU.
 */
enum confine_fd_class {
	CONFINE_FD_IGNORE = 0,
	CONFINE_FD_SELECTED_NODE,
	CONFINE_FD_UNEXPECTED_DRM,
};

bool confine_rdev_is_render_node(dev_t rdev);
enum confine_fd_class confine_classify_fd(mode_t mode, dev_t rdev,
                                           dev_t target_rdev);

/*
 * Explicit roles permitted for descriptors retained at the serving boundary.
 * stdio covers only fds 0 to 2 with caller-supplied regular or FIFO streams,
 * /dev/null, or a conventional tty character device. control is the exact
 * inherited serving socket; proc scan is the exact pre-opened /proc/self/fd
 * directory; proc status is the exact pre-opened /proc/self/status regular
 * file used for the memory metric. selected node is any character device to
 * the selected render node. Everything else is unexpected and fails closed;
 * there is no generic close-on-exec helper role, so arbitrary retained files,
 * devices, and anonymous descriptors are rejected regardless of descriptor
 * flags.
 */
enum confine_fd_role {
	CONFINE_FD_ROLE_UNEXPECTED = 0,
	CONFINE_FD_ROLE_STDIO,
	CONFINE_FD_ROLE_CONTROL,
	CONFINE_FD_ROLE_PROC_SCAN,
	CONFINE_FD_ROLE_PROC_STATUS,
	CONFINE_FD_ROLE_SELECTED_NODE,
};

enum confine_fd_role confine_classify_role(int fd, mode_t mode, dev_t rdev,
                                           dev_t target_rdev,
                                           int control_fd, int proc_fd_dir,
                                           int proc_status_fd);

/*
 * Disables core dumps and dumpability for the worker. Factored so the
 * GPU-free selftest can run the production path in a child process.
 */
int confine_disable_dumps(char *err, size_t err_len);

/*
 * Factored Linux seccomp boundary for an already-validated descriptor set.
 *
 * drm_fds[drm_fd_count] lists the exact descriptor numbers authorized for
 * DRM-class ioctls and protected from close. control_fd, when not -1, is the
 * inherited serving socket: sendmsg is allowed only on that number and close
 * on it is denied so the slot cannot be freed and reused while the grant is
 * active. proc_fd_dir is the pre-opened /proc/self/fd directory descriptor:
 * getdents64 is allowed only on that exact number, and close on it is denied
 * so the slot stays pinned while the grant is active. proc_status_fd is the
 * pre-opened /proc/self/status regular file: read and lseek already serve
 * retained descriptors, and close on that exact number is denied so the
 * memory metric descriptor stays pinned without adding a path or open grant.
 * Production confine_apply enumerates the selected render node's descriptors,
 * pins the directory and status file, and retains both until worker exit; the
 * GPU-free selftest calls this directly with prevalidated stand-in fds.
 * Returns 0 or -1 with a message in err.
 */
struct confine_fd_policy {
	const int *drm_fds;
	size_t drm_fd_count;
	int control_fd;
	int proc_fd_dir;
	int proc_status_fd;
};

int confine_install_fd_policy(const struct confine_fd_policy *policy,
                              char *err, size_t err_len);

/*
 * Bounded snapshot of every descriptor role intended to survive confinement.
 * The maximum covers the selected render-node descriptors plus the three
 * standard streams, the serving socket, the pinned scan directory, and the
 * pinned memory status file.
 */
#define CONFINE_MAX_DRM_FDS 64u
#define CONFINE_MAX_RETAINED_FDS (CONFINE_MAX_DRM_FDS + 6u)

struct confine_fd_identity {
	dev_t dev;
	ino_t ino;
	mode_t type;
	dev_t rdev;
};

struct confine_retained_fd {
	int fd;
	enum confine_fd_role role;
	struct confine_fd_identity identity;
};

struct confine_fd_snapshot {
	struct confine_retained_fd entries[CONFINE_MAX_RETAINED_FDS];
	size_t count;
};

/*
 * Snapshots the expected retained descriptor roles and identities for policy
 * and the caller-supplied standard streams before seccomp TSYNC. Standard
 * streams are inspected on fds 0 to 2 only: a closed standard stream is
 * recorded as absent, while a deleted stream keeps its open file identity.
 * Non-stdio descriptors outside policy are deliberately not recorded here;
 * production's pre-TSYNC scan rejects them separately. Returns 0 or -1 with a
 * message in err.
 */
int confine_snapshot_fd_roles(const struct confine_fd_policy *policy,
                              dev_t target_rdev,
                              struct confine_fd_snapshot *out,
                              char *err, size_t err_len);

/* Returns true when both snapshots contain the same roles and identities. */
bool confine_fd_snapshots_equal(const struct confine_fd_snapshot *expected,
                                const struct confine_fd_snapshot *actual);

/*
 * Production post-TSYNC recheck for the installed fd policy. Verifies that
 * the pinned /proc/self/fd directory still has the expected directory identity
 * (proc_dir_dev and proc_dir_ino), that every granted descriptor, the control
 * socket, and the pinned memory status file still have their expected
 * identity, that a fresh scan through the pinned directory finds only
 * permitted descriptor roles, and
 * that every retained role and identity exactly matches the pre-TSYNC
 * snapshot. A closed standard stream must remain absent, and an extra role,
 * missing role, or changed identity fails closed. The retained selected-node
 * descriptor set must exactly equal the granted set. The GPU-free selftest
 * calls this under the installed filter with a stand-in descriptor and
 * control socket.
 */
int confine_recheck_fd_policy(const struct confine_fd_policy *policy,
                              dev_t target_rdev,
                              dev_t control_dev,
                              ino_t control_ino,
                              dev_t proc_dir_dev,
                              ino_t proc_dir_ino,
                              const struct confine_fd_snapshot *expected,
                              char *err, size_t err_len);
#else
/* Applies Seatbelt to the initialized renderer before it reads guest requests. */
int confine_apply(const char *bundle_dir, char *err, size_t err_len);
#endif

#endif
