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

// runsc-fd-parking holds host FDs that are slow to release, so that the
// sandbox (Sentry) process never pays for their release.
// Such FDs include `AF_PACKET` sockets and KVM VM FDs.
// It also holds FDs that must stay open while the sandbox runs but that the
// Sentry must not keep, such as /dev/cpu_dma_latency.
//
// `runsc` starts one for each start or restore of a sandbox that has such
// FDs, and gives it these FDs:
//   - FD 3 is the pidfd (see pidfd_open(2)) of the sandbox process.
//   - FD 4 is a socket on which the Sentry sends more FDs to hold, in one
//     `SCM_RIGHTS` message. Anything else there (such as /dev/null) means no
//     socket.
//   - FDs 5 and up are the FDs to hold. `argv[1]` is their count.
//
// `argv[2]` and up are string predicates that describes one FD that this
// process takes from the message of the Sentry:
//
//   - A predicate that starts with `/` is the path of a character device.
//     It means "a character device with the same device number as the one at
//     that path".
//   - Any other predicate is the text of a `/proc/self/fd/N` link, such as
//     `anon_inode:kvm-vm`, of at most 31 bytes.
//     It means "an FD where the `/proc/self/fd/N` link has exactly this text".
//
// FDs that don't match any predicate get closed.
// `O_PATH` FDs never match anything.
//
// The release of an FD can block without limit, so this process kills itself
// if it can't get through that after 10 seconds, so that the FDs that match
// no predicate don't stay open.
//
// Once the sandbox process has exited, this process exits, which releases the
// held FDs. Exits sooner if it holds no FD once the Sentry has sent its
// message or closed the socket.
//
// Because one such process exists per sandbox, it must use minimal memory.
// Therefore, it is a minimal C binary (A Go binary would incur megabytes of
// runtime overhead, and periodic wakeups for Go garbage collection).
// It pivots onto a single .bss stack page (which shares the text's page table
// entry). After a 1-second grace period, it unmaps the entire address range
// above its own image (never, if the sandbox exits sooner). This frees the
// anonymous pages and page-table pages of that range, roughly halving the
// page-table cost and the anonymous memory of the process.
// The grace period keeps this work out of the sandbox startup hot path.

#include <asm/poll.h>     // POLLIN, POLLNVAL, struct pollfd.
#include <asm/socket.h>   // SOL_SOCKET.
#include <asm/unistd.h>   // __NR_* syscall numbers for the target arch.
#include <linux/errno.h>  // EAGAIN, EINTR.
#include <linux/fcntl.h>  // AT_*, F_GETFL, O_PATH.
#include <linux/prctl.h>  // PR_SET_MM.
#include <linux/stat.h>   // S_IFCHR, S_IFMT, STATX_TYPE, struct statx.
#include <linux/time.h>   // ITIMER_REAL, struct itimerval.

// LINT.IfChange
// The pidfd of the sandbox process.
// Marked as readable once the sandbox has exited.
#define SANDBOX_PIDFD 3

// The socket on which the Sentry sends FDs to hold.
#define SENTRY_SOCKET_FD 4

// The first held FD.
#define FIRST_HELD_FD 5

// This process reads at most this many predicates from `argv`, and receives
// at most this many FDs of the message of the Sentry.
#define MAX_PREDICATES 8
// LINT.ThenChange(../sandbox/fdparking.go)

// Kernel socket constants that the UAPI headers lack.
#define MSG_DONTWAIT 0x40
#define MSG_CMSG_CLOEXEC 0x40000000
#define SCM_RIGHTS 1

// Signal constants. <asm/signal.h> of older kernel headers needs `size_t`.
#define SIGALRM 14
#define SIG_UNBLOCK 1

// The size of a `struct cmsghdr`.
#define CMSG_HDR_LEN 16

// The time that this process has to receive the message of the Sentry and to
// release what it does not keep.
// LINT.IfChange
#define RECEIVE_SECONDS 10
// LINT.ThenChange(fdparking_test.go)

// The size of the text of a link predicate, with its NUL.
#define LINK_LEN 32

// The directory of the links of this process's FDs.
#define FD_LINK_DIR "/proc/self/fd/"

// The bytes of `FD_LINK_DIR`.
// In `.text`, so that the binary has no read-only data segment.
extern const char fd_link_dir[];
__asm__(
    ".globl fd_link_dir\n"
    "fd_link_dir:\n"
    "  .asciz \"" FD_LINK_DIR "\"\n");

#define PAGE 4096UL

// The largest page size this binary may be loaded with.
// ARM64 kernels can be built with 64KiB pages.
#define MAX_PAGE 65536UL

// The one page this process runs on after _start pivots off the original
// stack. Non-static so that the asm in _start can name it.
// Its bottom also holds this process's name (see `set_cmdline`).
char park_stack[PAGE] __attribute__((aligned(MAX_PAGE), used));

// The name this process reports in `/proc/<pid>/cmdline`.
// See `set_cmdline`.
#define PARKING_NAME "runsc-fd-parking"

// The name's bytes.
extern const char parking_name[];
__asm__(
    ".globl parking_name\n"
    "parking_name:\n"
    "  .asciz \"" PARKING_NAME "\"\n");

// Raw 5-argument syscall function.
#if defined(__x86_64__)
static long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8)
                   : "rcx", "r11", "memory");
  return ret;
}
#elif defined(__aarch64__)
static long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  register long x3 __asm__("x3") = a3;
  register long x4 __asm__("x4") = a4;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                   : "memory", "cc");
  return x0;
}
#else
#error "unsupported architecture"
#endif

static __attribute__((noreturn)) void sys_exit(long code) {
  for (;;) {
    sys5(__NR_exit_group, code, 0, 0, 0, 0);
  }
}

// set_cmdline points `/proc/self/cmdline` to a user-friendly name.
//
// The kernel serves the cmdline out of [mm->arg_start, mm->arg_end), which it
// set to the argv strings it wrote onto the original stack.
// `slim` will throw that stack away, so without this the sidecar would show as
// having an empty `/proc/<pid>/cmdline`, not great. This fixes that.
//
// Requires CAP_SYS_RESOURCE, otherwise falls back to not having a cmdline.
static void set_cmdline(void) {
  // Write byte-by-byte through a volatile pointer as we have no memcpy.
  volatile char* name = park_stack;
  for (unsigned long i = 0; i < sizeof(PARKING_NAME); i++) {
    name[i] = parking_name[i];
  }
  sys5(__NR_prctl, PR_SET_MM, PR_SET_MM_ARG_START, (long)park_stack, 0, 0);
  sys5(__NR_prctl, PR_SET_MM, PR_SET_MM_ARG_END,
       (long)(park_stack + sizeof(PARKING_NAME)), 0, 0);
}

// slim unmaps everything the kernel set up for us that the rest of the process
// does not need: the original stack, the vdso and the vvar pages.
// Unmaps the whole address range above our own image too.
//
// The one thing we must discover is how far up the range goes, because munmap
// rejects any range extending past TASK_SIZE, which depends on the architecture
// and on the kernel's page table configuration.
static void slim(void) {
  // The first address past our own image. `park_stack` is the only object in
  // .bss and is MAX_PAGE-aligned, so this is page-aligned whatever the kernel's
  // page size is.
  unsigned long floor = (unsigned long)park_stack + MAX_PAGE;
  unsigned long lo = 0;          // Largest length known to be accepted.
  unsigned long hi = 1UL << 62;  // Smallest length known to be rejected.
  while (hi - lo > PAGE) {
    unsigned long mid = lo + (((hi - lo) / 2) & ~(PAGE - 1));
    if (sys5(__NR_munmap, (long)floor, (long)mid, 0, 0, 0) == 0) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
}

// The kernel's native 64-bit timespec.
struct kernel_timespec {
  long tv_sec;
  long tv_nsec;
};

// The kernel's `struct sigaction`.
struct kernel_sigaction {
  long sa_handler;
  long sa_flags;
  long sa_restorer;
  long sa_mask;
};

// The kernel's `struct user_msghdr`.
struct user_msghdr {
  void* msg_name;
  int msg_namelen;
  void* msg_iov;
  unsigned long msg_iovlen;
  void* msg_control;
  unsigned long msg_controllen;
  unsigned int msg_flags;
};

// The `SCM_RIGHTS` control message of the Sentry: the fields of a
// `struct cmsghdr`, then the FDs.
struct fd_message {
  unsigned long cmsg_len;
  int cmsg_level;
  int cmsg_type;
  int fds[MAX_PREDICATES];
};

// What an FD must be to match a predicate. See `struct predicate` below too.
enum predicate_kind {
  // Nothing matches.
  PREDICATE_NONE,
  // The `/proc/self/fd/N` link of the FD has the text `link`.
  PREDICATE_LINK,
  // The FD is a character device with the number `rdev_major:rdev_minor`.
  PREDICATE_DEVICE,
};

// A predicate describes one FD that this process takes from the Sentry.
struct predicate {
  enum predicate_kind kind;
  char link[LINK_LEN];
  unsigned int rdev_major;
  unsigned int rdev_minor;
};

// parse_predicate fills `p` from the predicate argument `text`.
static void parse_predicate(struct predicate* p, const char* text) {
  p->kind = PREDICATE_NONE;
  if (text[0] == '/') {
    struct statx stx;
    if (sys5(__NR_statx, AT_FDCWD, (long)text, 0, STATX_TYPE, (long)&stx) ==
            0 &&
        (stx.stx_mode & S_IFMT) == S_IFCHR) {
      p->kind = PREDICATE_DEVICE;
      p->rdev_major = stx.stx_rdev_major;
      p->rdev_minor = stx.stx_rdev_minor;
    }
    return;
  }
  // `volatile` because the compiler must not make a `memcpy` call out of the
  // loop.
  volatile char* link = p->link;
  for (int i = 0; i < LINK_LEN; i++) {
    link[i] = text[i];
    if (!text[i]) {  // End-of-string marker
      p->kind = PREDICATE_LINK;
      return;
    }
  }
}

// take_or_close keeps `fd` open if it matches one of the `count` predicates,
// and consumes that predicate. Otherwise, it closes `fd`.
// Returns 1 if it keeps `fd` open.
static int take_or_close(int fd, struct predicate* predicates, int count) {
  // Reject O_PATH FDs.
  long flags = sys5(__NR_fcntl, fd, F_GETFL, 0, 0, 0);
  if (flags < 0 || (flags & O_PATH)) {
    sys5(__NR_close, fd, 0, 0, 0, 0);
    return 0;
  }

  // `FD_LINK_DIR`, then `fd` in decimal, at the end of `path`.
  // An FD number can't have more than 10 decimal digits.
  // `volatile` because the compiler must not make a `memcpy` call out of the
  // loop.
  char path[sizeof(FD_LINK_DIR) + 10];
  volatile char* start = path + sizeof(path);
  *--start = 0;
  int rest = fd;
  do {
    *--start = '0' + rest % 10;
  } while (rest /= 10);
  for (int i = sizeof(FD_LINK_DIR) - 1; i > 0;) {
    *--start = fd_link_dir[--i];
  }

  // The NUL at the end of `path` is the empty path of `AT_EMPTY_PATH`.
  struct statx stx;
  int is_device =
      sys5(__NR_statx, fd, (long)(path + sizeof(path) - 1),
           AT_EMPTY_PATH | AT_STATX_DONT_SYNC, STATX_TYPE, (long)&stx) == 0 &&
      (stx.stx_mode & S_IFMT) == S_IFCHR;

  // The link of a character device is a path.
  // The kernel puts no null byte in that case, and cuts the text off at
  // `LINK_LEN`.
  char link[LINK_LEN];
  long len = is_device ? -1
                       : sys5(__NR_readlinkat, AT_FDCWD, (long)start,
                              (long)link, LINK_LEN, 0);

  for (int i = 0; i < count; i++) {
    struct predicate* p = &predicates[i];
    int match = 0;
    if (p->kind == PREDICATE_DEVICE) {
      match = is_device && stx.stx_rdev_major == p->rdev_major &&
              stx.stx_rdev_minor == p->rdev_minor;
    } else if (p->kind == PREDICATE_LINK) {
      long same = 0;
      while (same < len && link[same] == p->link[same]) {
        same++;
      }
      match = same == len && same < LINK_LEN && !p->link[same];
    }
    if (match) {
      p->kind = PREDICATE_NONE;
      return 1;
    }
  }
  // No match, close it.
  sys5(__NR_close, fd, 0, 0, 0, 0);
  return 0;
}

// receive_fds receives the one message that the Sentry sends on
// `SENTRY_SOCKET_FD`, and takes the FDs of the message that match one of the
// `count` predicates.
// Adds the number of FDs that it takes to `*held`.
// Returns 0 if more FDs may still come.
static int receive_fds(struct predicate* predicates, int count, int* held) {
  struct fd_message control;
  struct user_msghdr msg;
  msg.msg_name = 0;
  msg.msg_namelen = 0;
  msg.msg_iov = 0;
  msg.msg_iovlen = 0;
  msg.msg_control = &control;
  msg.msg_controllen = sizeof(control);
  msg.msg_flags = 0;
  long n = sys5(__NR_recvmsg, SENTRY_SOCKET_FD, (long)&msg,
                MSG_DONTWAIT | MSG_CMSG_CLOEXEC, 0, 0);
  if (n == -EINTR || n == -EAGAIN) {
    return 0;
  }
  if (n >= 0 && msg.msg_controllen >= CMSG_HDR_LEN &&
      control.cmsg_level == SOL_SOCKET && control.cmsg_type == SCM_RIGHTS) {
    int received = (control.cmsg_len - CMSG_HDR_LEN) / sizeof(int);
    for (int i = 0; i < received; i++) {
      *held += take_or_close(control.fds[i], predicates, count);
    }
  }
  return 1;
}

// fdparking_main holds FDs until the sandbox process has exited.
// `sp` is the original stack pointer: `argc`, then `argv`.
__attribute__((noreturn, used)) void fdparking_main(long* sp) {
  long argc = sp[0];
  char** argv = (char**)(sp + 1);

  // `argv[1]` is the number of inherited FDs to hold, in decimal.
  int held = 0;
  if (argc > 1) {
    for (const char* count = argv[1]; *count >= '0' && *count <= '9'; count++) {
      held = held * 10 + (*count - '0');
    }
  }

  // `slim` unmaps `argv`, and the message of the Sentry can come after that.
  struct predicate predicates[MAX_PREDICATES];
  int predicate_count = 0;
  while (predicate_count < MAX_PREDICATES && 2 + predicate_count < argc) {
    parse_predicate(&predicates[predicate_count], argv[2 + predicate_count]);
    predicate_count++;
  }

  // Close out any unexpected FD beyond the ones we understand.
  if (sys5(__NR_close_range, FIRST_HELD_FD + held, ~0U, 0, 0, 0) < 0) {
    sys_exit(1);  // Can't close them, panic.
  }

  struct pollfd pfd[2];
  pfd[0].fd = SANDBOX_PIDFD;
  pfd[0].events = POLLIN;
  pfd[1].fd = predicate_count ? SENTRY_SOCKET_FD : -1;
  pfd[1].events = POLLIN;
  // This is a weird way to allocate a 1-second timespec, but necessary to
  // avoid it being pushed onto a new mapping.
  long one_second = 1;
  __asm__("" : "+r"(one_second));
  struct kernel_timespec grace;
  grace.tv_sec = one_second;
  grace.tv_nsec = 0;
  struct kernel_timespec* timeout = &grace;
  long n;
  for (;;) {
    n = sys5(__NR_ppoll, (long)pfd, 2, (long)timeout, 0, 0);
    if (n == -EINTR) {
      continue;
    }
    if (n < 0 || pfd[0].revents) {
      break;
    }
    if (n == 0) {
      // Grace period elapsed and sandbox still running. Do the deferred work.
      set_cmdline();
      slim();
      timeout = 0;
      continue;
    }
    // The release of an FD that the Sentry sent can block without limit:
    // either in `close`, or in the `recvmsg` that discards it, or in the
    // close of the socket that it waits in.
    // To avoid this, commit sacrifice after `RECEIVE_SECONDS`, which also
    // releases all FDs.
    struct kernel_sigaction terminate;
    terminate.sa_handler = 0;
    terminate.sa_flags = 0;
    terminate.sa_restorer = 0;
    terminate.sa_mask = 0;
    unsigned long alarm_mask = 1UL << (SIGALRM - 1);
    struct itimerval limit;
    limit.it_interval.tv_sec = 0;
    limit.it_interval.tv_usec = 0;
    limit.it_value.tv_sec = RECEIVE_SECONDS * one_second;
    limit.it_value.tv_usec = 0;
    if (sys5(__NR_rt_sigaction, SIGALRM, (long)&terminate, 0,
             sizeof(alarm_mask), 0) < 0 ||
        sys5(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&alarm_mask, 0,
             sizeof(alarm_mask), 0) < 0 ||
        sys5(__NR_setitimer, ITIMER_REAL, (long)&limit, 0, 0, 0) < 0) {
      sys_exit(1);  // Can't set time limit, panic.
    }
    // Receive at once: FDs that wait in the socket are charged to the user of
    // the Sentry, which all sandboxes can share.
    if (receive_fds(predicates, predicate_count, &held)) {
      if (!held) {
        sys_exit(0);  // Nothing to hold.
      }
      sys5(__NR_close, SENTRY_SOCKET_FD, 0, 0, 0, 0);
      pfd[1].fd = -1;
    }
    // Disarm the timer.
    limit.it_value.tv_sec = 0;
    sys5(__NR_setitimer, ITIMER_REAL, (long)&limit, 0, 0, 0);
  }

  // The exit releases the held FDs.
  sys_exit(n < 0 || (pfd[0].revents & POLLNVAL));
}

// Process entry point: pivot onto `park_stack` and call `fdparking_main` with
// the original stack pointer.
#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  movq %rsp, %rdi\n"
    "  leaq park_stack+4096(%rip), %rsp\n"
    "  call fdparking_main\n"
    "  ud2\n");
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    ".type _start, @function\n"
    ".p2align 2\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  adrp x1, park_stack\n"
    "  add x1, x1, :lo12:park_stack\n"
    "  add x1, x1, 4096\n"
    "  mov sp, x1\n"
    "  bl fdparking_main\n"
    "  brk #0\n");
#endif
