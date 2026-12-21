# Binder Reference Trace

This directory holds `linux.trace`. The file is the output of `binderprobe` on a real Linux kernel. The probe runs 60 binder cases. Each case prints lines of the form `<case> <who> <n> <text>`. The first line of the trace is `REF-KERNEL <release>`. The last line is `BINDERPROBE-DONE 60`.

The trace is the reference for gVisor. The test `TestE2EBinderMatchesLinux` compares each probe line of the gVisor output with this file.

## How the trace was recorded

| Item | Value |
| :--- | :--- |
| Date | 2026-11-25 |
| Kernel package | `linux-image-unsigned-7.0.0-44-generic`, version `7.0.0-44.44` |
| Kernel release | `7.0.0-44-generic` |
| Module | `binder_linux.ko` from `linux-modules-7.0.0-44-generic` |
| Host | QEMU with KVM, 2 CPUs, 1024 MiB, in Ubuntu 26.04.1 on WSL2 |
| Kernel command line | `console=ttyS0 rdinit=/init panic=-1 quiet loglevel=0 lsm=capability` |
| Active LSM list | `lockdown,capability,ima,evm` |
| Probe | `internal/acceptprog/binderprobe` |
| Probe source hash | SHA-256 of `abi.go`, `binder.go`, `cases.go`, `cases_coverage.go`, and `main.go`, concatenated in that order: `e9c1b8995113944bda72b05c46afb508c1238ad4d1de3aa4a307e7a1d783face` |
| Script | `scripts/binderref/run.sh` |

The option `lsm=capability` does not remove `lockdown`, `ima`, and `evm`. The script prints the LSM list to standard error.

The timing of the `fork-share` case can change one line. In the recording of 2026-11-25 the first attempt lost the `BR_REPLY` of line 167, so the script refused the set. The second attempt had three equal boots and matched the committed trace. When a recording is refused for this reason, run the script again. Do not edit the trace.

The case `signal` records that a signal which interrupts a blocking binder read gives `EINTR` on this kernel. The handler is installed with `SA_RESTART`, and the read is not restarted. A gVisor run must match this line.

## How to record the trace again

1. Build the probe on any host with Go: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o binderprobe ./internal/acceptprog/binderprobe`.
2. Build the init program: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o init scripts/binderref/init.go`.
3. Copy both files to `/var/tmp/binderref` in the Ubuntu distribution of WSL2.
4. Open a root shell in that distribution, and change to the repository root.
5. Run `scripts/binderref/run.sh > e2e/testdata/binder/linux.trace`. The script installs its tools on the first run.

The script checks the SHA-256 of each package and of each extracted file against the values in the script. It boots the kernel three times. It keeps the trace only when the three runs are equal and each run passes the checks.

To check three existing recordings without a boot, run `scripts/binderref/run.sh --check RUN1 RUN2 RUN3`.

## What the checks refuse

The script refuses a recording that has one of these faults:

- A line that contains `timeout`, `exit=`, or `no reply`.
- A line that is not a probe line.
- A first line that is not `REF-KERNEL`, or a last line that is not `BINDERPROBE-DONE 60`.
- Two runs that have a different number of lines or different bytes.

## The rule

Never edit `linux.trace` by hand. Do not add, remove, or reorder a line. When the probe changes, record the trace again with the steps above. When gVisor differs from the trace, change gVisor or the probe, and record the trace again.
