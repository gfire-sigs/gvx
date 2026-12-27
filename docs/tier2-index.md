# Tier 2 Sibling Index

> [!IMPORTANT]
> `go run ./tools/upstream -mode=index` generates this file. Do not edit it. Run the command with `-check` to fail when this file differs from the working tree.

This table lists every non-test sibling source file inside an upstream package. A sibling file carries an underscore-delimited `_windows`, `_darwin`, or `_xplat` filename token.
The index excludes test files.

Each summary quotes the first sentence of the file comment or the first documented top-level declaration.
Consult [`architecture.md`](architecture.md#22-three-tier-upstream-isolation-model) for Tier 2 isolation rules.

| File | Summary |
| :--- | :--- |
| `pkg/abi/abi_darwin.go` | Host specifies the guest ABI target on macOS hosts. |
| `pkg/abi/abi_windows.go` | Host specifies the guest ABI target on Windows hosts. |
| `pkg/abi/linux/ashmem_xplat.go` | Ashmem protocol constants. |
| `pkg/abi/linux/binder_xplat.go` | Binder protocol numbers and structures. |
| `pkg/abi/linux/file_xplat.go` | F_SEAL_FUTURE_WRITE prevents new writes without revoking existing writable mappings. |
| `pkg/abi/linux/ioctl_tun_xplat.go` | Additional /dev/net/tun ioctl numbers, flags, and offload bits from uapi/linux/if_tun.h. |
| `pkg/abi/linux/ioctl_xplat.go` | ioctl(2) requests of uapi/linux/sockios.h that gvx adds to the list in ioctl.go. |
| `pkg/abi/linux/iouring_xplat.go` | Additional io_uring_setup(2) flags beyond iouring.go. |
| `pkg/abi/linux/mm_tasksize_xplat.go` | The upstream initializer of TaskSize takes the first size that makes mmap return EINVAL. |
| `pkg/abi/linux/netlink_xplat.go` | Netlink ACK flags from uapi/linux/netlink.h that gvx adds alongside netlink.go without modifying the upstream file. |
| `pkg/abi/linux/prctl_xplat.go` | Lock bits of PR_SET_SECUREBITS. |
| `pkg/cpuid/cntfrq_xplat_arm64.s` | No file comment. |
| `pkg/cpuid/cpuinfo_darwin_arm64.go` | platformMIDR returns the MIDR_EL1 value of the guest on this host. |
| `pkg/cpuid/cpuinfo_windows_arm64.go` | platformMIDR returns the MIDR_EL1 value of the guest on this host. |
| `pkg/cpuid/cpuinfo_xplat_arm64.go` | readCNTFRQ returns CNTFRQ_EL0, the frequency of the system counter in Hz. |
| `pkg/cpuid/guest_xplat_amd64.go` | RestrictXSAVE returns a copy of fs for guests that run with xcr0 in XCR0. |
| `pkg/cpuid/hwcap_darwin_arm64.go` | platformHWCap derives AT_HWCAP and AT_HWCAP2 from the hw.optional sysctl keys that the Darwin kernel publishes for each Arm feature. |
| `pkg/cpuid/hwcap_windows_arm64.go` | centralProcessorKey holds the ID registers that Windows publishes for processor 0. |
| `pkg/cpuid/hwcap_xplat.go` | platformHWCap reads /proc/self/auxv on Android and returns an error on platforms without a registered HWCAP source. |
| `pkg/cpuid/hwcap_xplat_arm64.go` | hwcapEntry maps one host feature to the AT_HWCAP or AT_HWCAP2 bit that the feature implies. |
| `pkg/cpuid/profile_xplat.go` | PortableProfileName selects the profile with the smallest baseline of the architecture: x86-64-v2 on amd64 and armv8.0 on arm64. |
| `pkg/cpuid/profile_xplat_amd64.go` | archProfile holds one microarchitecture level of the x86-64 psABI and the features of its processor generation. |
| `pkg/cpuid/profile_xplat_arm64.go` | archProfile holds the AT_HWCAP bits of one profile. |
| `pkg/erofs/xattr_xplat.go` | Sizes and flags of the on-disk xattr structures. |
| `pkg/errors/linuxerr/errno_xplat.go` | FromErrno returns the canonical linuxerr singleton for raw Linux errno e, or nil when e is 0 or not a defined Linux errno. |
| `pkg/fd/broker_windows.go` | WindowsFileBroker performs capability-checked file operations beneath host mount handles pinned before hostlockdown.Apply(). |
| `pkg/fd/fd_darwin.go` | HostHandle wraps a macOS file descriptor with explicit single-owner Close and Release semantics. |
| `pkg/fd/fd_other_xplat.go` | HostHandle wraps a POSIX file descriptor with explicit single-owner Close and Release semantics. |
| `pkg/fd/fd_windows.go` | HostHandle wraps a Windows syscall.Handle with explicit single-owner Close and Release semantics. |
| `pkg/fd/hosthandle_guard_xplat.go` | handleGuard keeps the OS handle of a HostHandle open while a call uses it. |
| `pkg/fdchannel/fdchannel_windows.go` | NewConnectedSockets returns ENOSYS on Windows. |
| `pkg/fdnotifier/fdnotifier_darwin.go` | The poll(2) event bits of macOS. |
| `pkg/fdnotifier/fdnotifier_portable_xplat.go` | Package fdnotifier contains an adapter that translates IO events from native FDs to the notifications in the waiter package. |
| `pkg/fdnotifier/fdnotifier_windows.go` | NonBlockingPoll reports every requested event as ready. |
| `pkg/fdnotifier/kqueue_darwin.go` | Package fdnotifier translates native I/O events into waiter notifications. |
| `pkg/flipcall/futex_darwin.go` | No file comment. |
| `pkg/flipcall/futex_windows.go` | No file comment. |
| `pkg/hostarch/hostarch_arm64_xplat.go` | hostPageShiftXplat selects PageShift on arm64 hosts. |
| `pkg/memutil/arena_registry_xplat.go` | ErrNotArena reports that a slice does not lie inside a mapping that AllocateAnonymousArena returned. |
| `pkg/memutil/memfd_exec_verify_other_xplat.go` | VerifyExecMapping returns nil. |
| `pkg/memutil/memfd_exec_verify_xplat.go` | VerifyExecMapping maps one page of fd with PROT_EXEC and unmaps it again. |
| `pkg/memutil/memutil_darwin.go` | taskPortCache runs a task_self_trap function once and keeps the port name. |
| `pkg/memutil/memutil_darwin_amd64.s` | No file comment. |
| `pkg/memutil/memutil_darwin_arm64.s` | No file comment. |
| `pkg/memutil/memutil_windows.go` | mapProtection holds the three Win32 views of one POSIX protection request. |
| `pkg/rawfile/rawfile_darwin.go` | SizeofIovec is the size of a unix.Iovec in bytes. |
| `pkg/rawfile/rawfile_windows.go` | SizeofIovec is the size of a unix.Iovec in bytes. |
| `pkg/ring0/bluepill_darwin.go` | BluepillExitReason identifies why the in-partition Ring-0 / EL1 stub exited to Sentry. |
| `pkg/ring0/bluepill_windows.go` | BluepillExitReason identifies why the in-partition Ring-0 / EL1 stub exited to Sentry. |
| `pkg/ring0/pagetables/pcids_asid_xplat.go` | linuxASIDBits is the ASID width that sizes limitPCID on Linux hosts. |
| `pkg/ring0/pagetables/pcids_darwin_arm64.go` | GetASIDBits returns 16 on Apple Silicon ARMv8.6-A CPUs. |
| `pkg/ring0/pagetables/pcids_windows_arm64.go` | GetASIDBits returns 16 on Windows ARM64 CPUs. |
| `pkg/safecopy/safecopy_xplat.go` | Package safecopy copies data across memory regions and translates fault errors into EFAULT. |
| `pkg/sentry/arch/fpsimd_layout_xplat.go` | The arm64 fpu.State holds the body of the Linux struct fpsimd_context, without its record header: FPSR, then FPCR, then V0 to V31. |
| `pkg/sentry/arch/ptrace_amd64_xplat.go` | PtraceSetRegs implements Context.PtraceSetRegs. |
| `pkg/sentry/arch/signal_amd64_fault_xplat.go` | setFaultInSignalContext fills the trap number and the error code of sc from the recorded fault when info matches it. |
| `pkg/sentry/arch/signal_arm64_fpsimd_xplat.go` | faultESR returns the ESR_EL1 value for the recorded fault when info matches it, or false when no matching fault is recorded. |
| `pkg/sentry/arch/signal_fault_xplat.go` | pendingFault records an unhandled user fault until signal frame setup consumes it. |
| `pkg/sentry/devices/memdev/hwrng_xplat.go` | RegisterHWRandom registers /dev/hw_random in vfsObj. |
| `pkg/sentry/devices/memdev/kmsg_xplat.go` | RegisterKmsg registers /dev/kmsg in vfsObj. |
| `pkg/sentry/devices/memdev/memdev_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/devices/nvproxy/nvconf/hostdriver_stub_xplat.go` | HostDriverVersion reports that Linux host NVIDIA driver probing is disabled unless built on Linux with the nvproxy build tag. |
| `pkg/sentry/devices/tundev/vnet_xplat.go` | This file implements TUNGETFEATURES, TUNGETVNETHDRSZ, TUNSETVNETHDRSZ, TUNSETOFFLOAD, and TUNSETQUEUE ioctls for /dev/net/tun. |
| `pkg/sentry/fdimport/flags_darwin.go` | No file comment. |
| `pkg/sentry/fdimport/flags_xplat.go` | No file comment. |
| `pkg/sentry/fsimpl/cgroup2fs/cgroup2fs_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/fsimpl/cgroup2fs/cpu_xplat.go` | This file enforces cpu.max and reports the throttle counters of cpu.stat. |
| `pkg/sentry/fsimpl/cgroup2fs/cpuset_xplat.go` | cpusetCpusEffective implements read-only cpuset.cpus.effective. |
| `pkg/sentry/fsimpl/cgroup2fs/io_xplat.go` | ioCtrl implements the cgroup v2 "io" block I/O accounting controller. |
| `pkg/sentry/fsimpl/cgroup2fs/memory_oom_log_xplat.go` | The OOM killer of Linux writes a report to the kernel log for each kill. |
| `pkg/sentry/fsimpl/cgroup2fs/memory_xplat.go` | This file adds two parts of the memory controller that runc, containerd, and docker read: the file memory.stat, and the enforcement of memory.max. |
| `pkg/sentry/fsimpl/cgroup2fs/migration_xplat.go` | migrationTarget returns a task of the process that a write of pid to cgroup.procs moves, or nil if there is none. |
| `pkg/sentry/fsimpl/cgroup2fs/pids_xplat.go` | SetRootPidsMax sets the tamper-proof sandbox-wide PID limit on the root cgroup2 pids controller of k. |
| `pkg/sentry/fsimpl/devpts/vmin_xplat.go` | vtimeUnit is the 0.1-second step of termios c_cc\[VTIME\]. |
| `pkg/sentry/fsimpl/erofs/blockstats_xplat.go` | The image file of an EROFS file system is a disk of the sandbox when the mount passes InternalFilesystemOptions.BlockStats. |
| `pkg/sentry/fsimpl/erofs/imagebytes_xplat.go` | ImageBytes returns the mapping of the image. |
| `pkg/sentry/fsimpl/erofs/immutable_xplat.go` | ImmutableReadOnly reports that an EROFS image mapping is read-only and immutable for the lifetime of the filesystem instance. |
| `pkg/sentry/fsimpl/erofs/xattr_xplat.go` | listXattr returns the extended attribute names visible to creds. |
| `pkg/sentry/fsimpl/eventfd/eventfd_xplat.go` | IsHostBacked reports whether efd is backed by a host eventfd descriptor. |
| `pkg/sentry/fsimpl/host/fd_darwin.go` | IsTTY returns whether the given file descriptor is a terminal. |
| `pkg/sentry/fsimpl/host/fd_xplat.go` | IsTTY returns whether the given file descriptor is a terminal. |
| `pkg/sentry/fsimpl/kernfs/fd_xattr_xplat.go` | Directory descriptors and path lookups share the same xattr permission checks. |
| `pkg/sentry/fsimpl/overlay/dentry_cache_xplat.go` | defaultMaxUnusedDentries is the default number of unreferenced dentries that a filesystem keeps for later lookups. |
| `pkg/sentry/fsimpl/overlay/dir_rwmutex_xplat.go` | dirRWMutex is a read-write lock replacing dirMutex so concurrent cached path-component lookups share d.dirMu while mutations take an exclusive write lock. |
| `pkg/sentry/fsimpl/overlay/dirdev_xplat.go` | dirDevice returns the device numbers of the directories of an overlay. |
| `pkg/sentry/fsimpl/overlay/io_xplat.go` | shouldAccountUpperTmpfsIO reports whether this overlay represents a block device (such as the rootfs overlay on vda) whose upper layer is tmpfs rather than a self-accounting block filesystem such as ... |
| `pkg/sentry/fsimpl/overlay/mountopts_xplat.go` | stripBenignMountOptions removes Linux overlayfs mount options whose behavior matches gVisor's overlay implementation as a no-op, while reporting any unsupported option value so the caller returns ... |
| `pkg/sentry/fsimpl/overlay/overlay_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/fsimpl/overlay/scratch_xplat.go` | scratchFilterAccess drops MayWrite on regular files, directories, and symlinks when FilesystemOptions.Scratch is enabled because mutations target the upper layer. |
| `pkg/sentry/fsimpl/overlay/upper_xplat.go` | readOnlyImage is implemented by a file system that mounts a read-only image, such as the ext4 image of an Android guest. |
| `pkg/sentry/fsimpl/proc/diskstats_xplat.go` | /proc/diskstats and /proc/partitions list the disks of the sandbox. |
| `pkg/sentry/fsimpl/proc/memstat_xplat.go` | memStat holds the memory of one sandbox, in bytes. |
| `pkg/sentry/fsimpl/proc/netconf_xplat.go` | The files of the IPv4 conf and neigh directories that this file lists hold one integer each. |
| `pkg/sentry/fsimpl/proc/nvproxy_stub_xplat.go` | No file comment. |
| `pkg/sentry/fsimpl/proc/pressure_model_xplat.go` | pressureSpec is a parsed trigger. |
| `pkg/sentry/fsimpl/proc/pressure_monitor_xplat.go` | pressureStates holds the pressure state of each sandbox. |
| `pkg/sentry/fsimpl/proc/pressure_xplat.go` | pressureResource describes one file of /proc/pressure. |
| `pkg/sentry/fsimpl/proc/proc_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/fsimpl/proc/rpfilter_xplat.go` | The files net/ipv4/conf/{all,default}/rp_filter belong to the network namespace of the opener, and net/ipv4/conf/&lt;link&gt;/rp_filter belongs to one link. |
| `pkg/sentry/fsimpl/proc/stat_xplat.go` | statStartStackField is the number of the startstack field in /proc/\[pid\]/stat. |
| `pkg/sentry/fsimpl/proc/task_net_xplat.go` | netfilterTableNames is the content of /proc/net/ip_tables_names and /proc/net/ip6_tables_names. |
| `pkg/sentry/fsimpl/proc/tasks_sys_conntrack_xplat.go` | The files of /proc/sys/net/netfilter that set the connection tracker. |
| `pkg/sentry/fsimpl/proc/tasks_sys_kmsg_xplat.go` | The files kernel/dmesg_restrict, kernel/printk_devkmsg, and kernel/printk show and set values of the kernel log of the kernel. |
| `pkg/sentry/fsimpl/proc/tasks_sys_neigh_xplat.go` | The directories /proc/sys/net/ipv4/neigh/default and /proc/sys/net/ipv6/neigh/default hold gc_thresh1, gc_thresh2, and gc_thresh3 of the ARP table and the ND table. |
| `pkg/sentry/fsimpl/proc/tasks_sys_node_xplat.go` | The sysctl files of the node agent (kubelet, containerd, runc, and k3s) store their values. |
| `pkg/sentry/fsimpl/proc/tasks_sys_xplat.go` | The directories /proc/sys/net/{ipv4,ipv6}/{conf,neigh} expose one subdirectory for each live network link in the caller's network namespace. |
| `pkg/sentry/fsimpl/sys/blockclass_xplat.go` | /sys/block, /sys/class/block, and /sys/dev/block list the disks of the sandbox (package blockdev). |
| `pkg/sentry/fsimpl/sys/bpffs_object_xplat.go` | A pinned BPF object is a regular file of bpffs. |
| `pkg/sentry/fsimpl/sys/bpffs_xplat.go` | Linux creates the empty directory /sys/fs/bpf at boot. |
| `pkg/sentry/fsimpl/sys/ext_xplat.go` | ErrTopologyConflict reports a duplicate or invalid sysfs path across registered extension topologies. |
| `pkg/sentry/fsimpl/sys/input_xplat.go` | /sys/devices/virtual/input, /sys/class/input, and the links 13:N of /sys/dev/char show the input devices of an Android guest. |
| `pkg/sentry/fsimpl/sys/ipset_xplat.go` | maxSetsFile is /sys/module/ip_set/parameters/max_sets. |
| `pkg/sentry/fsimpl/sys/nameddisk_xplat.go` | A named disk has the files of a virtio disk, plus the writable files below. |
| `pkg/sentry/fsimpl/sys/netclass_xplat.go` | /sys/class/net has one directory for each link of the network namespace of the reader, as on Linux. |
| `pkg/sentry/fsimpl/sys/numa_xplat.go` | withNodeCPULinks adds a cpuN symlink targeting ../../cpu/cpuN to the entries of /sys/devices/system/node/node0 for each of the cores CPUs, matching drivers/base/node.c:register_cpu_under_node(). |
| `pkg/sentry/fsimpl/sys/sys_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/fsimpl/sys/topology_xplat.go` | vfsTopologies holds the topologies of each sandbox, with the VFS as the key. |
| `pkg/sentry/fsimpl/sys/xtrecent_xplat.go` | /sys/module/xt_recent/parameters holds the module parameters ip_list_tot and ip_pkt_list_tot of the iptables recent match. |
| `pkg/sentry/fsimpl/tmpfs/regular_file_allocate_xplat.go` | ServesFallocateModes marks this description as supporting nonzero fallocate modes. |
| `pkg/sentry/fsutil/file_range_set_xplat.go` | Reserve allocates zeroed backing for gaps in the page-aligned range mr. |
| `pkg/sentry/hostcpu/getcpu_darwin.go` | libSystem exports int pthread_cpu_number_np(size_t \*cpu_number_out) since macOS 11. |
| `pkg/sentry/hostcpu/getcpu_darwin_amd64.s` | No file comment. |
| `pkg/sentry/hostcpu/getcpu_darwin_arm64.s` | No file comment. |
| `pkg/sentry/hostcpu/getcpu_windows.go` | processorNumber is PROCESSOR_NUMBER from winnt.h. |
| `pkg/sentry/hostcpu/hostcpu_darwin.go` | CurrentCPU returns the active logical CPU index on macOS. |
| `pkg/sentry/hostcpu/hostcpu_windows.go` | CurrentCPU returns the active logical CPU index on Windows. |
| `pkg/sentry/hostfd/hostfd_darwin.go` | No file comment. |
| `pkg/sentry/hostfd/hostfd_windows.go` | No file comment. |
| `pkg/sentry/inet/context_xplat.go` | CtxNamespace is a Context.Value key for a referenced \*Namespace carried by off-task contexts (such as io_uring workerContext). |
| `pkg/sentry/inet/namespace_restore_xplat.go` | StackCreatorProvider is an optional interface implemented by Stack values that supply a NetworkStackCreator during namespace creation or restore. |
| `pkg/sentry/kernel/addrhole_xplat.go` | UserAddressHoles implements platform.AddressHolePlatform. |
| `pkg/sentry/kernel/aio_xplat.go` | aioContext wraps Task.AsyncContext with references captured at QueueAIO time. |
| `pkg/sentry/kernel/android_xplat.go` | androidGuests holds the kernels that run an Android guest. |
| `pkg/sentry/kernel/auth/keyset_xplat.go` | RemoveKeyrings drops each keyring in unused if the set still contains that exact key. |
| `pkg/sentry/kernel/caller_context_xplat.go` | callerContextID is the type of the Context.Value keys in this file. |
| `pkg/sentry/kernel/copyunit_xplat.go` | CopyUnit implements platform.CopyUnitPlatform. |
| `pkg/sentry/kernel/cpu_bandwidth_xplat.go` | This file holds the budget of the CPU bandwidth control of cgroup v2 (cpu.max). |
| `pkg/sentry/kernel/cpu_meter_xplat.go` | cpuMeter measures the wall time in which a task goroutine runs, in the state RunningApp or RunningSys. |
| `pkg/sentry/kernel/engine_fault_xplat.go` | engineFaults holds the cause of the last engine fault of each kernel weakly, so a kernel dropped by a test frees its entry automatically. |
| `pkg/sentry/kernel/ext_state_xplat.go` | kernelExtState owns savable per-Kernel state inside Kernel.additionalCheckpointState so checkpoint and restore preserve reported memory, kernel log rings, and per-Kernel module or sysctl tables ... |
| `pkg/sentry/kernel/fd_table_xplat.go` | TryDecRefNotLast drops one reference of f unless it is the last. |
| `pkg/sentry/kernel/futex/wait_complete_xplat.go` | CompleteWait unregisters w and reports whether a wakeup arrived. |
| `pkg/sentry/kernel/hostblock_xplat.go` | HostBlockSize implements platform.HostBlockPlatform. |
| `pkg/sentry/kernel/ipc_namespace_xplat.go` | shmRmidForcedFallback backs zero-valued IPCNamespace structs in tests that bypass NewIPCNamespace. |
| `pkg/sentry/kernel/kernel_xplat_amd64_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/kernel/kernel_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/kernel/kmsg_boot_xplat.go` | bootMessages are the lines that the Sentry writes to the kernel log at boot when it starts the guest. |
| `pkg/sentry/kernel/kmsg_xplat.go` | Per-descriptor /dev/kmsg rate limits matching Linux DEFAULT_RATELIMIT_INTERVAL and DEFAULT_RATELIMIT_BURST. |
| `pkg/sentry/kernel/pipe/fifo_open_wait_xplat.go` | IsFIFOOpenWait reports whether w is the waitable that VFSPipe.Open blocks on while a blocking FIFO open waits for its peer. |
| `pkg/sentry/kernel/ptrace_gs_xplat.go` | ptraceUserModifiedGS notifies the address space of target that a ptrace request changed the GS base of target. |
| `pkg/sentry/kernel/seccomp_vsyscall_other_xplat.go` | emulateVsyscall emulates the vsyscall sysno at addr. |
| `pkg/sentry/kernel/seccomp_vsyscall_xplat.go` | emulateVsyscall emulates the vsyscall sysno at addr, and it replaces doVsyscall. |
| `pkg/sentry/kernel/shm/rmid_xplat.go` | RmidForced returns kernel.shm_rmid_forced of the registry. |
| `pkg/sentry/kernel/signal_order_xplat.go` | dequeueSignalForDeliveryLocked gives task-local, synchronous signals priority at delivery, as Linux's dequeue_synchronous_signal does. |
| `pkg/sentry/kernel/syslog_xplat.go` | This file implements the kernel log ring of the guest that printk populates in Linux. |
| `pkg/sentry/kernel/task_activity_xplat.go` | IdleTaskActivityChan reports whether no task is running and returns the channel that closes when the next task becomes runnable. |
| `pkg/sentry/kernel/task_cpu_bandwidth_xplat.go` | CPUBandwidthProvider is the optional interface of a Cgroup2 node that has a CPU budget. |
| `pkg/sentry/kernel/task_exit_hook_xplat.go` | TaskHook runs on the goroutine of the task t that it is called for. |
| `pkg/sentry/kernel/task_exit_xplat.go` | ignoreParentNoticeLocked acknowledges the parent notice of t, whose tracer detached, when the parent ignores SIGCHLD. |
| `pkg/sentry/kernel/task_interrupt_xplat.go` | ClearSpuriousInterrupt clears a pending interrupt on t when no signal, stop, freeze, kill, exit, or CPU-bandwidth throttle requires t to leave a blocking wait. |
| `pkg/sentry/kernel/task_key_xplat.go` | withSessionKeyringReclaim runs op, which may assign t.sessionKeyring and takes t.mu itself. |
| `pkg/sentry/kernel/task_pull_state_xplat.go` | PullFullStateChecked captures full platform register and floating-point state for all tasks and returns any platform errors. |
| `pkg/sentry/kernel/thread_group_events_xplat.go` | SupervisorInfraValue returns the value for sandbox-global non-identity infrastructure keys from k.SupervisorContext(), and nil for every task-identity key (credentials, filesystem root/cwd, ... |
| `pkg/sentry/kernel/thread_identity_xplat.go` | xplatContextID is the type of the context.Context.Value keys that upstream does not define. |
| `pkg/sentry/kernel/timekeeper_s2idle_xplat.go` | Timekeeper refreshes VDSO parameters after clock resets detected during GetTime so post-suspend reads do not wait for the next updater tick. |
| `pkg/sentry/kernel/total_memory_xplat.go` | reportedTotals caches the total memory that each Kernel reports without retaining dropped Kernels strongly. |
| `pkg/sentry/loader/elf_sharedpage_xplat.go` | mergeSharedPagePerms grants the union of permissions to any host page that holds parts of two or more PT_LOAD segments. |
| `pkg/sentry/mm/addrhole_xplat.go` | addressHoles returns the gaps inside the guest address range that no mapping may use, in ascending order. |
| `pkg/sentry/mm/copyunit_xplat.go` | copyRangeLocked returns the range to copy when a write to ar breaks copy-on-write in pseg. |
| `pkg/sentry/mm/gvx_exec_image_xplat.go` | ExecImageAt implements platform.ExecImageProvider.ExecImageAt. |
| `pkg/sentry/mm/hostwrite_darwin.go` | The macOS platforms map the same pages that the Sentry writes, so these functions do nothing and inline away. |
| `pkg/sentry/mm/hostwrite_observe_xplat.go` | hostWriteNoter is a memory file that reports Sentry writes. |
| `pkg/sentry/mm/madvise_remove_xplat.go` | MadviseRemove punches holes in the backing files of shared mappings. |
| `pkg/sentry/mm/pinned_xplat.go` | WithPinnedMappings calls f with the internal mappings of the length bytes at addr. |
| `pkg/sentry/pgalloc/alloc_aligned_xplat.go` | findUnfreeAllocGap selects a free gap and target range in unfree for alloc, aligning small allocations to host pages when possible. |
| `pkg/sentry/pgalloc/destroy_status_xplat.go` | IsBackingOpen reports whether f owns an open backing file and has not started asynchronous destruction. |
| `pkg/sentry/pgalloc/host_usage_windows.go` | HostCommittedBytes returns the bytes of the chunk mappings of f that Windows reports as MEM_COMMIT. |
| `pkg/sentry/pgalloc/hostwrite_darwin.go` | hostWriteHooks is empty on macOS, whose platforms map the pages of the memory file themselves. |
| `pkg/sentry/pgalloc/hostwrite_observe_xplat.go` | The Windows systrap engine runs guest code from patched copies of memory-file pages. |
| `pkg/sentry/pgalloc/memory_file_darwin.go` | darwinAnonCommitMask matches the XNU mincore(2) dirty and paged-out bits that distinguish a committed anonymous page from an untouched (0x80), MADV_FREE_REUSABLE (0x81), or zero-read-only (0x83) page. |
| `pkg/sentry/pgalloc/memory_file_non_darwin_xplat.go` | No file comment. |
| `pkg/sentry/pgalloc/memory_file_windows.go` | NewDefaultMemoryFile creates a Windows MemoryFile backed by anonymous virtual memory (or pagefile-backed sections when opts.SharedSection is set). |
| `pkg/sentry/pgalloc/memory_file_xplat.go` | backingReleaseUnit honors a larger preferred block size on memory files inside a nested Linux sandbox. |
| `pkg/sentry/pgalloc/residency_windows.go` | ObserveResidency registers fn to inspect pages that appear non-resident in the Sentry mapping of f. |
| `pkg/sentry/pgalloc/residency_xplat.go` | No file comment. |
| `pkg/sentry/pgalloc/save_restore_xplat.go` | saveRestoreXplat stores per-file save, restore, and destruction state. |
| `pkg/sentry/pgalloc/usage_scan_xplat.go` | canSkipUsageScan reports whether UpdateUsage may skip its scan because the usage of the memory file equals the committed bytes that it already knows. |
| `pkg/sentry/pgalloc/usage_stats_xplat.go` | ErrMemoryFileDestroyed reports that a MemoryFile has started asynchronous destruction and no longer drains pending releases. |
| `pkg/sentry/platform/addrhole_xplat.go` | AddressHolePlatform is an optional interface of a Platform. |
| `pkg/sentry/platform/context_error_xplat.go` | Unwrap returns the underlying error so errors.Is and errors.As inspect wrapped causes inside ContextError. |
| `pkg/sentry/platform/copyunit_xplat.go` | CopyUnitPlatform is an optional interface of a Platform. |
| `pkg/sentry/platform/exec_image_xplat.go` | MappingKind says what backs the virtual memory area that holds an address. |
| `pkg/sentry/platform/kvm/machine_nocgo_xplat.go` | init defaults direct kvm.New callers on linux/amd64 to full bounded address space mapping and clamps PhysicalAddressBits to at most 40 bits. |
| `pkg/sentry/platform/kvm/mmap_defer_amd64_nocgo_xplat.go` | NewDeferredMmap opens KVM on linux/amd64 (!cgo) without mapping the entire address space or installing a SYS_MMAP seccomp trap yet. |
| `pkg/sentry/platform/kvm/mmap_defer_other_xplat.go` | NewDeferredMmap delegates to New on arm64 and cgo builds, where KVM maps the full bounded address space directly instead of trapping SYS_MMAP. |
| `pkg/sentry/platform/kvm/mmap_slots_xplat.go` | HasMappedVirtualAddr reports whether the KVM memory slot covering virtual is mapped in k. |
| `pkg/sentry/platform/mmap_min_addr_android_xplat.go` | systemMMapMinAddrSource is the source file. |
| `pkg/sentry/platform/mmap_min_addr_darwin.go` | SystemMMapMinAddr returns the minimum guest user virtual address on macOS. |
| `pkg/sentry/platform/mmap_min_addr_measure_xplat.go` | probeMMapMinAddrLimit bounds measureMMapMinAddr. |
| `pkg/sentry/platform/mmap_min_addr_windows.go` | SystemMMapMinAddr returns the minimum guest user virtual address on Windows. |
| `pkg/sentry/platform/platforms/platforms_darwin.go` | This file makes the platforms package buildable on Darwin. |
| `pkg/sentry/platform/platforms/platforms_hvf_darwin.go` | No file comment. |
| `pkg/sentry/platform/platforms/platforms_windows.go` | No file comment. |
| `pkg/sentry/platform/systrap/address_space_windows.go` | execBlock is one page of a guest mapping that allows execution. |
| `pkg/sentry/platform/systrap/alias_windows.go` | A frame of the memory file can have several views: one address space maps it twice, or two address spaces share it. |
| `pkg/sentry/platform/systrap/arch_windows_amd64.go` | FS base on Windows amd64. |
| `pkg/sentry/platform/systrap/arch_windows_arm64.go` | Windows runs a guest svc #0 as an NT system call, and EL0 code cannot read CTR_EL0. |
| `pkg/sentry/platform/systrap/code_image_xplat.go` | The amd64 SYSCALL scan and the arm64 non-zero SVC scan change byte runs that decode as those instructions. |
| `pkg/sentry/platform/systrap/context_windows.go` | Context implements platform.Context with one stub thread for each context. |
| `pkg/sentry/platform/systrap/debug_windows.go` | debugger owns the debug object that receives every fault of every stub process. |
| `pkg/sentry/platform/systrap/fastisland_windows.go` | A trampoline island is one page of slots in the guest address space. |
| `pkg/sentry/platform/systrap/fastpath_windows.go` | The fast path replaces the debug stop of a patched system call. |
| `pkg/sentry/platform/systrap/fastselftest_windows.go` | selfTestFast proves the fast path on this host. |
| `pkg/sentry/platform/systrap/fault_access_xplat.go` | faultAccessInferrer finds the access of a fault when the host kernel reports none. |
| `pkg/sentry/platform/systrap/hostctx_darwin_amd64.go` | newHostContext allocates a 16-byte-aligned Windows AMD64 CONTEXT buffer for cross-platform unit tests running under darwin/amd64. |
| `pkg/sentry/platform/systrap/hostctx_windows_amd64.go` | The vector registers above the first 128 bits are the extended state of the thread. |
| `pkg/sentry/platform/systrap/hostctx_xplat_amd64.go` | hostContext holds one Windows AMD64 CONTEXT record. |
| `pkg/sentry/platform/systrap/hostctx_xplat_arm64.go` | hostContext holds one Windows ARM64_NT_CONTEXT record. |
| `pkg/sentry/platform/systrap/hostpage_xplat.go` | hostPageSize is the page size of the host kernel. |
| `pkg/sentry/platform/systrap/hostwrite_windows.go` | The Sentry writes guest memory through its own mapping of the memory file: the copy-out of read(2), recv(2), and process_vm_writev(2), a ptrace poke, and the write(2) of a file that a guest maps ... |
| `pkg/sentry/platform/systrap/icache_xplat_amd64.go` | flushICache does nothing on amd64, whose instruction fetch sees every store. |
| `pkg/sentry/platform/systrap/icache_xplat_arm64.go` | flushICache makes the instructions in \[addr, addr+length) visible to instruction fetch through every mapping of the same memory. |
| `pkg/sentry/platform/systrap/icache_xplat_arm64.s` | func flushICache(addr, length uintptr) Cleans the D-cache to the point of unification and invalidates the I-cache for \[addr, addr+length), with the line sizes of CTR_EL0. |
| `pkg/sentry/platform/systrap/idle_stubs_android_xplat.go` | androidIdleStubs is the number of idle stubs that globalPool keeps on Android. |
| `pkg/sentry/platform/systrap/idle_stubs_xplat.go` | defaultIdleStubLimit returns the number of idle stubs that globalPool keeps. |
| `pkg/sentry/platform/systrap/islandarena_xplat.go` | This file holds the state machine of the trampoline slots of one address space. |
| `pkg/sentry/platform/systrap/islandslot_xplat.go` | islandSlot describes one trampoline slot of the Windows engine. |
| `pkg/sentry/platform/systrap/membarrier_windows.go` | NT statuses of a call on a thread or a process that is ending. |
| `pkg/sentry/platform/systrap/mseal_probe_xplat.go` | msealTrapped reports whether the seccomp filter of the process answers mseal(2) with SIGSYS, which crashes the Go runtime. |
| `pkg/sentry/platform/systrap/nt_windows.go` | This file binds the Windows calls of the engine. |
| `pkg/sentry/platform/systrap/patcher_amd64_xplat.go` | The amd64 patcher rewrites two instruction classes of a Linux guest. |
| `pkg/sentry/platform/systrap/patcher_arm64_xplat.go` | The arm64 patcher rewrites four instruction classes of a Linux guest. |
| `pkg/sentry/platform/systrap/platform_darwin.go` | Platform is the darwin systrap backend. |
| `pkg/sentry/platform/systrap/platform_windows.go` | Platform implements platform.Platform with stub processes that run the guest natively. |
| `pkg/sentry/platform/systrap/probe_windows.go` | probeMM is the minimal MemoryManager of Probe. |
| `pkg/sentry/platform/systrap/ptrace_thread_xplat.go` | ptraceWorker pins every Linux ptrace operation in systrap to one OS thread. |
| `pkg/sentry/platform/systrap/residency_windows.go` | Guest code executes inside stub processes, so pages that a stub faults in do not enter the working set of the Sentry process. |
| `pkg/sentry/platform/systrap/rseq_xplat.go` | rseqFlagUnregister is RSEQ_FLAG_UNREGISTER of linux/rseq.h. |
| `pkg/sentry/platform/systrap/rseq_xplat_amd64.go` | rseqSig is the RSEQ_SIG value that the C library uses on amd64. |
| `pkg/sentry/platform/systrap/rseq_xplat_arm64.go` | rseqSig is the RSEQ_SIG value that the C library uses on arm64. |
| `pkg/sentry/platform/systrap/rseqarea/rseqarea_cgo_xplat.go` | Package rseqarea finds the rseq area that the C library registered for the calling thread. |
| `pkg/sentry/platform/systrap/rseqarea/rseqarea_nocgo_xplat.go` | Package rseqarea finds the rseq area that the C library registered for the calling thread. |
| `pkg/sentry/platform/systrap/seccomp_notify_xplat.go` | seccompNotifyBusy becomes true when the kernel refuses a seccomp listener with EBUSY. |
| `pkg/sentry/platform/systrap/section_windows.go` | blockSize is the page size of the Windows engine. |
| `pkg/sentry/platform/systrap/segmem_emul_amd64_xplat.go` | x86 EFLAGS arithmetic status bits. |
| `pkg/sentry/platform/systrap/sites_amd64_xplat.go` | siteInfo describes one patched instruction. |
| `pkg/sentry/platform/systrap/spin_windows.go` | The two sides of the handoff poll the handoff word for a while before they sleep on an event. |
| `pkg/sentry/platform/systrap/spinpause_amd64_xplat.s` | No file comment. |
| `pkg/sentry/platform/systrap/spinpause_arm64_xplat.s` | No file comment. |
| `pkg/sentry/platform/systrap/spinpause_xplat.go` | winSpinPause issues a CPU pause or yield hint inside the Sentry fast-path polling loop so sibling hardware threads can advance the stub process without pipeline starvation or memory-order violation ... |
| `pkg/sentry/platform/systrap/storestep_windows.go` | A guest can store into the page that holds the instruction that it runs. |
| `pkg/sentry/platform/systrap/stubcode_amd64_xplat.go` | The Windows engine has no C toolchain step, so Go code generates the amd64 slot and the spill routine of the fast path. |
| `pkg/sentry/platform/systrap/stubcode_arm64_xplat.go` | The Windows engine has no C toolchain step, so Go code generates the spill routine of the fast path. |
| `pkg/sentry/platform/systrap/stubfilter/stubfilter_amd64_xplat.go` | StubProcessWithInitGSBase returns StubProcess plus an allow rule for arch_prctl(ARCH_SET_GS) from initStubProcess with a stub stack address. |
| `pkg/sentry/platform/systrap/stubfilter/stubfilter_noarch_xplat.go` | RuntimePrecompiledPrograms compiles the architecture-specific stub seccomp programs at runtime on non-amd64 hosts. |
| `pkg/sentry/platform/systrap/stubfilter_lookup_xplat.go` | The go branch of gVisor checks in stubfilter_precompiled.go, which its generator built on amd64. |
| `pkg/sentry/platform/systrap/stubhost_windows.go` | The Sentry cannot start a process after hostlockdown.Apply, because the lockdown job allows one process. |
| `pkg/sentry/platform/systrap/stubimage_windows.go` | stubImageNamePrefix starts the name of every stub image file. |
| `pkg/sentry/platform/systrap/stubimage_xplat.go` | The stub image is the executable that Windows maps into a stub process. |
| `pkg/sentry/platform/systrap/stubproc_windows.go` | windowTakenError reports the window that the loader or the kernel already used in a new stub. |
| `pkg/sentry/platform/systrap/subblock_host_xplat.go` | subprocessBlockHost runs the stub side of the sub-block layer through the syscall thread of a subprocess. |
| `pkg/sentry/platform/systrap/subblock_xplat.go` | A host with 16 KB pages cannot map a 4 KB guest page. |
| `pkg/sentry/platform/systrap/subprocess_destroy_xplat.go` | idleStubLimit returns the maximum number of idle stubs that globalPool keeps. |
| `pkg/sentry/platform/systrap/substore_xplat.go` | A guest store into a composite page faults, because the stub maps the page without write access. |
| `pkg/sentry/platform/systrap/substore_xplat_arm64.go` | A guest store into a composite page faults (subblock_xplat.go). |
| `pkg/sentry/platform/systrap/substore_xplat_other.go` | emulateGuestStore reports that the engine cannot run a guest store for the thread. |
| `pkg/sentry/platform/systrap/syscall_thread_amd64_xplat.go` | setStubGSBase makes the stub thread call arch_prctl(ARCH_SET_GS). |
| `pkg/sentry/platform/systrap/syscall_thread_noarch_xplat.go` | setStubGSBase does nothing. |
| `pkg/sentry/platform/systrap/sysmsg_budget_xplat.go` | canCreateSysmsgThread reports whether a stub may spawn another sysmsg thread within the platform limit while accounting for stack slots left out of use. |
| `pkg/sentry/platform/systrap/sysmsg_limit_android_xplat.go` | androidMaxSysmsgThreads bounds the sysmsg threads of one stub on Android. |
| `pkg/sentry/platform/systrap/sysmsg_limit_xplat.go` | sysmsgThreadLimit returns the largest number of sysmsg threads of one stub for a Sentry with procs base GOMAXPROCS. |
| `pkg/sentry/platform/systrap/systrap_xplat.go` | PlatformName is the registration name of the unified systrap backend. |
| `pkg/sentry/platform/systrap/thread_windows.go` | thread is one guest thread: a thread of a stub process. |
| `pkg/sentry/platform/systrap/unmap_regions_xplat.go` | sealedHoles lists the address ranges that the host kernel refuses to unmap. |
| `pkg/sentry/platform/systrap/usertrap/rewrite_xplat_amd64.go` | siteWrite describes one step of a syscall patch or unpatch within the jmpInstLen bytes of a patch site. |
| `pkg/sentry/platform/systrap/viewmap_xplat.go` | The Windows engine keeps the guest window of a stub process as one large placeholder. |
| `pkg/sentry/platform/systrap/windowlayout_xplat.go` | guestRange is one window of the guest address space. |
| `pkg/sentry/platform/systrap/winsysmsg_amd64_xplat.go` | winRegs is the register block of an amd64 winSysmsg. |
| `pkg/sentry/platform/systrap/winsysmsg_arm64_xplat.go` | winRegs is the register block of an arm64 winSysmsg. |
| `pkg/sentry/platform/systrap/winsysmsg_xplat.go` | The Windows fast path keeps one shared page for each guest thread: the winSysmsg. |
| `pkg/sentry/platform/systrap/x86decode_xplat.go` | decodeX86 decodes the instruction at the start of b in 64-bit mode. |
| `pkg/sentry/selfmaps/snapshot_xplat.go` | ParseSnapshot parses an immutable listing read from a caller-owned maps FD. |
| `pkg/sentry/socket/netfilter/addrtype_matcher_xplat.go` | This file implements the xt_addrtype match (iptables "-m addrtype"). |
| `pkg/sentry/socket/netfilter/connmark_matcher_xplat.go` | This file implements the xt_connmark match (iptables "-m connmark"). |
| `pkg/sentry/socket/netfilter/connmark_target_xplat.go` | This file implements the iptables "CONNMARK" target (net/netfilter/xt_connmark.c). |
| `pkg/sentry/socket/netfilter/goto_xplat.go` | IPT_F_GOTO is the flag of struct ipt_ip that turns the jump of a rule into a goto. |
| `pkg/sentry/socket/netfilter/icmp_matcher_xplat.go` | This file implements the iptables "icmp" and "icmp6" matches (icmp_match and icmp6_match in net/netfilter/xt_tcpudp.c). |
| `pkg/sentry/socket/netfilter/ipset_packet_xplat.go` | Protocol numbers that the extraction of ports needs. |
| `pkg/sentry/socket/netfilter/ipset_sockopt_xplat.go` | SO_IP_SET is the socket option at level SOL_IP with which iptables resolves the names of sets to indexes. |
| `pkg/sentry/socket/netfilter/limit_matcher_xplat.go` | This file implements the iptables "limit" match (net/netfilter/xt_limit.c). |
| `pkg/sentry/socket/netfilter/log_target_xplat.go` | This file implements the iptables "LOG" target (net/netfilter/xt_LOG.c). |
| `pkg/sentry/socket/netfilter/netfilter_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/socket/netfilter/nflog_target_xplat.go` | This file implements the iptables "NFLOG" target (net/netfilter/xt_NFLOG.c). |
| `pkg/sentry/socket/netfilter/physdev_matcher_xplat.go` | This file implements the iptables "physdev" match (net/netfilter/xt_physdev.c). |
| `pkg/sentry/socket/netfilter/port_range_xplat.go` | DestinationPortRange returns the matched TCP destination port range and whether the destination port match is inverted. |
| `pkg/sentry/socket/netfilter/recent_matcher_xplat.go` | This file implements the iptables "recent" match (net/netfilter/xt_recent.c). |
| `pkg/sentry/socket/netfilter/recent_module_xplat.go` | RecentModule holds the module parameters of xt_recent. |
| `pkg/sentry/socket/netfilter/rpfilter_matcher_xplat.go` | This file implements the xt_rpfilter match (iptables "-m rpfilter"). |
| `pkg/sentry/socket/netfilter/savable_xplat.go` | This file holds the state methods of the upstream matchers and targets that carry no "+stateify savable" tag. |
| `pkg/sentry/socket/netfilter/set_matcher_xplat.go` | setInfo is struct xt_set_info: the set and the way a packet selects the element of the set. |
| `pkg/sentry/socket/netfilter/set_target_xplat.go` | SetTargetName is the name of the SET target, which adds the packet to a set, removes it from a set, or maps its set element to the packet mark. |
| `pkg/sentry/socket/netfilter/statistic_matcher_xplat.go` | This file implements the xt_statistic match (iptables "-m statistic"). |
| `pkg/sentry/socket/netfilter/zz_extensions_xplat.go` | revisionMatchMaker stamps the match revision byte into the marshalled XTEntryMatch header when the underlying matchMaker leaves it at zero. |
| `pkg/sentry/socket/netlink/ack_xplat.go` | Bitmask flags stored in Socket.nlFlags for SOL_NETLINK boolean options. |
| `pkg/sentry/socket/netlink/android_xplat.go` | androidRouteGroupMax is the highest multicast group of NETLINK_ROUTE in Linux 6.12, the kernel of Android 16 (RTNLGRP_STATS). |
| `pkg/sentry/socket/netlink/batch_xplat.go` | SendBatchAcks sends each acknowledgement or error in ms in its own datagram, as Linux netlink_ack does for netfilter batches. |
| `pkg/sentry/socket/netlink/dump_xplat.go` | This file implements the resumable dump of a netlink socket. |
| `pkg/sentry/socket/netlink/groups_xplat.go` | silentGroups holds the rtnetlink groups that a socket may join although the sentry sends them no message. |
| `pkg/sentry/socket/netlink/kernel_datagram_xplat.go` | SendKernelDatagram queues payload for the reader of s as one datagram from the kernel. |
| `pkg/sentry/socket/netlink/netfilter/ctnetlink_xplat.go` | This file implements the subsystem NFNL_SUBSYS_CTNETLINK of NETLINK_NETFILTER, which conntrack-tools and the kube-proxy of Kubernetes use to list and delete tracked connections. |
| `pkg/sentry/socket/netlink/netfilter/ipset_xplat.go` | This file implements the subsystem NFNL_SUBSYS_IPSET of NETLINK_NETFILTER. |
| `pkg/sentry/socket/netlink/netfilter/ulog_xplat.go` | This file implements the subsystem NFNL_SUBSYS_ULOG of NETLINK_NETFILTER for an Android guest. |
| `pkg/sentry/socket/netlink/netlink_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/socket/netlink/progress_xplat.go` | This file records how far the reader of a uevent socket has read, so that a kernel sender can wait for the reader. |
| `pkg/sentry/socket/netlink/provider_xplat.go` | Protocols returns the sorted netlink protocols that have a registered provider. |
| `pkg/sentry/socket/netlink/route/dump_chunks_xplat.go` | processRouteDump splits link, address and route listings at message boundaries. |
| `pkg/sentry/socket/netlink/route/link_stats_xplat.go` | rtnlLinkStats64Fields is the number of 64-bit counters in struct rtnl_link_stats64 of Linux 6.8, which ends with rx_otherhost_dropped. |
| `pkg/sentry/socket/netlink/route/neigh_dump_xplat.go` | neighDump is the dump of a neighbor table or an FDB. |
| `pkg/sentry/socket/netlink/route/neigh_xplat.go` | Neighbor attributes and constants of include/uapi/linux/neighbour.h. |
| `pkg/sentry/socket/netlink/route/rule_xplat.go` | Routing rule messages, attributes, and flags of include/uapi/linux/fib_rules.h. |
| `pkg/sentry/socket/netlink/uevent/broadcast_xplat.go` | ueventGroup is the multicast group of the kernel events of NETLINK_KOBJECT_UEVENT. |
| `pkg/sentry/socket/netstack/bindport_xplat.go` | checkPrivilegedPort returns EACCES when addr names a port below net.ipv4.ip_unprivileged_port_start of the network namespace of the socket and the caller lacks CAP_NET_BIND_SERVICE in that namespace. |
| `pkg/sentry/socket/netstack/bridge_netfilter_xplat.go` | BridgeNetfilter reports whether the bridges of the network namespace pass the IP frames that they forward through the iptables hooks. |
| `pkg/sentry/socket/netstack/bridgeport_xplat.go` | bridgePortUpdate holds validated bridge port attribute updates parsed from IFLA_PROTINFO or IFLA_INFO_SLAVE_DATA. |
| `pkg/sentry/socket/netstack/conntrack_sysctl_xplat.go` | The methods below give /proc/sys/net/netfilter access to the connection tracker of the stack. |
| `pkg/sentry/socket/netstack/ethtool_xplat.go` | The ioctl SIOCETHTOOL follows net/ethtool/ioctl.c of Linux. |
| `pkg/sentry/socket/netstack/hostfilter_xplat.go` | hostFilterEndpoint drops the unicast frames that the Ethernet layer of a veth end marks as addressed to another host, before they reach the IP layer. |
| `pkg/sentry/socket/netstack/ifaddr_xplat.go` | setInterfaceAddrIoctl implements the SIOCSIFADDR and SIOCSIFNETMASK ioctls for the link that ifr names. |
| `pkg/sentry/socket/netstack/linkconf_values_xplat.go` | The IPv4 conf and neigh directories hold one file for each setting and link, such as conf/&lt;link&gt;/proxy_arp and neigh/&lt;link&gt;/proxy_delay. |
| `pkg/sentry/socket/netstack/linkconf_xplat.go` | martianLoopbackEndpoint is the per-endpoint route_localnet of the IPv4 endpoint. |
| `pkg/sentry/socket/netstack/linkhooks_xplat.go` | The stack keeps some state of a link outside of the tcpip stack: the ethtool features and the rp_filter value. |
| `pkg/sentry/socket/netstack/linkkind_xplat.go` | NewLinkRequest describes one RTM_NEWLINK request for a registered link kind. |
| `pkg/sentry/socket/netstack/linkmtu_xplat.go` | vethLink is the link end that the Ethernet wrapper of a veth link sits on. |
| `pkg/sentry/socket/netstack/linkstate_xplat.go` | LinkStateListener is the interface of the link endpoint of a kind with LinkKind.AdminState. |
| `pkg/sentry/socket/netstack/namespace_restore_xplat.go` | NewStackCreator returns a savable inet.NetworkStackCreator that constructs isolated child network namespace stacks configured from root. |
| `pkg/sentry/socket/netstack/neighbor_xplat.go` | SetNeighborGCThresholds sets gc_thresh1, gc_thresh2, and gc_thresh3 of the neighbor table of the protocol. |
| `pkg/sentry/socket/netstack/netstack_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/socket/netstack/packet_sockname_xplat.go` | Linux AF_PACKET getsockname(2), recvfrom(2)/recvmsg(2), and sendto(2) sockaddr_ll encoding and validation matching net/packet/af_packet.c. |
| `pkg/sentry/socket/netstack/packetmmap/marshal_xplat.go` | Lock-free PACKET_RX_RING sockaddr_ll hardware type and address encoding using Stack.NICARPHardwareType. |
| `pkg/sentry/socket/netstack/route_xplat.go` | useXplatRoutes enables policy-routing hooks while keeping upstream route methods intact in stack.go. |
| `pkg/sentry/socket/netstack/rpfilter_xplat.go` | The IPv4 sysctl rp_filter has three files in each network namespace: conf/all/rp_filter, conf/default/rp_filter, and conf/&lt;link&gt;/rp_filter. |
| `pkg/sentry/socket/netstack/sysctl_store_xplat.go` | A network namespace has one Stack, so the Stack keeps the /proc/sys/net values that the network stack itself does not own: a value that a write stored, the forwarding switches, and ... |
| `pkg/sentry/socket/netstack/sysctl_xplat.go` | SetTCPFinTimeout sets how long an orphaned TCP connection stays in FIN-WAIT-2. |
| `pkg/sentry/socket/netstack/vxlan_xplat.go` | Attributes of IFLA_INFO_DATA for the kind "vxlan", from include/uapi/linux/if_link.h. |
| `pkg/sentry/socket/packet_addr_xplat.go` | AF_PACKET sockaddr_ll decoding supporting Linux variable-length getsockname(2)/recvfrom(2) addresses (12 + sll_halen bytes) in AddressAndFamily and Sentry strace. |
| `pkg/sentry/socket/socket_xplat.go` | ProviderTypes returns the type names of the registered providers of each address family, in registration order. |
| `pkg/sentry/socket/unix/recv_xplat.go` | packetEndpointReader mirrors EndpointReader while recording whether the endpoint returned syserr.ErrClosedForReceive (peer EOF) rather than a real zero-length packet. |
| `pkg/sentry/socket/unix/seqpacket_xplat.go` | init registers seqpacketProvider before the provider of unix.go. |
| `pkg/sentry/socket/unix/transport/host_eof_xplat.go` | IsHostBackedXplat reports whether e receives from a host-backed socket instead of an in-memory message queue. |
| `pkg/sentry/socket/unix/transport/seqpacket_xplat.go` | seqpacketEndpoint is a SOCK_SEQPACKET connectioned endpoint. |
| `pkg/sentry/socket/unix/transport/transport_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/syscalls/linux/bpf_object_xplat.go` | bpfMaxBytes is the largest number of bytes that the BPF objects of one kernel can account for. |
| `pkg/sentry/syscalls/linux/iouring_ops_epoll_xplat.go` | epollCtlArgs holds submit-time copied arguments for IORING_OP_EPOLL_CTL. |
| `pkg/sentry/syscalls/linux/iouring_ops_fd_xplat.go` | closeArgs holds submit-time arguments for IORING_OP_CLOSE. |
| `pkg/sentry/syscalls/linux/iouring_ops_file_xplat.go` | syncFileRangeArgs stores submit-time arguments for IORING_OP_SYNC_FILE_RANGE. |
| `pkg/sentry/syscalls/linux/iouring_ops_fixed_xplat.go` | fixedRWArgs holds submit-time parameters for READ_FIXED, WRITE_FIXED, READV_FIXED, and WRITEV_FIXED requests. |
| `pkg/sentry/syscalls/linux/iouring_ops_futex_xplat.go` | futexWord names one 32-bit futex word. |
| `pkg/sentry/syscalls/linux/iouring_ops_msgring_xplat.go` | msgRingArgs holds the submit-time fields for IORING_OP_MSG_RING. |
| `pkg/sentry/syscalls/linux/iouring_ops_net_recv_xplat.go` | recvArgs holds the submit-time options and the progress of RECV and RECVMSG. |
| `pkg/sentry/syscalls/linux/iouring_ops_net_recvmsg_xplat.go` | passcreder matches socket implementations that expose SO_PASSCRED without importing pkg/sentry/socket/unix/transport from a Tier 2 sibling file. |
| `pkg/sentry/syscalls/linux/iouring_ops_net_send_xplat.go` | sendArgs holds submit-time copied ranges and options for SEND, SEND_ZC, SENDMSG, and SENDMSG_ZC. |
| `pkg/sentry/syscalls/linux/iouring_ops_net_socket_xplat.go` | socketArgs holds submit-time parameters for IORING_OP_SOCKET. |
| `pkg/sentry/syscalls/linux/iouring_ops_net_xplat.go` | checkTaskFDTable reports whether an SCM_RIGHTS body of req may use the current descriptor table of ic.Task. |
| `pkg/sentry/syscalls/linux/iouring_ops_path_xplat.go` | openatArgs stores submit-time copied arguments for IORING_OP_OPENAT and IORING_OP_OPENAT2. |
| `pkg/sentry/syscalls/linux/iouring_ops_pbuf_xplat.go` | maxReadMultishotBatch bounds the number of consecutive chunks read in one task-work pass so multishot reads never spin the task goroutine. |
| `pkg/sentry/syscalls/linux/iouring_ops_rw_xplat.go` | rwArgs holds submit-time copied buffer ranges and options for READ, WRITE, READV, and WRITEV requests. |
| `pkg/sentry/syscalls/linux/iouring_ops_waitid_xplat.go` | waitidArgs holds submit-time parameters and resolved target state for IORING_OP_WAITID. |
| `pkg/sentry/syscalls/linux/iouring_ops_xattr_xplat.go` | setxattrArgs stores submit-time copied arguments for IORING_OP_FSETXATTR and IORING_OP_SETXATTR. |
| `pkg/sentry/syscalls/linux/linux_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/sentry/syscalls/linux/sys_bpf_pin_xplat.go` | Offsets of the fields of union bpf_attr for BPF_OBJ_PIN and BPF_OBJ_GET. |
| `pkg/sentry/syscalls/linux/sys_bpf_prog_xplat.go` | Offsets of the fields of union bpf_attr for the program commands. |
| `pkg/sentry/syscalls/linux/sys_bpf_xplat.go` | Offsets of the fields of union bpf_attr for the map commands. |
| `pkg/sentry/syscalls/linux/sys_file_xplat.go` | checkFallocateMode rejects nonzero modes on files that ignore the mode. |
| `pkg/sentry/syscalls/linux/sys_futex_xplat.go` | futexWaitRestartBlockXplat restarts relative FUTEX_WAIT through futexWaitDurationXplat after a handled signal or stop. |
| `pkg/sentry/syscalls/linux/sys_inotify_xplat.go` | inotifyWatchAdmitter lets a dentry refuse a new guest watch when the host event bridge of its filesystem is full. |
| `pkg/sentry/syscalls/linux/sys_iouring_xplat.go` | ioUringSetupXplat implements Linux syscall io_uring_setup(2) using pkg/sentry/iouring. |
| `pkg/sentry/syscalls/linux/sys_prctl_xplat.go` | The lock bits of PR_SET_SECUREBITS are not enforced in an Android guest. |
| `pkg/sentry/syscalls/linux/sys_sched_xplat.go` | An Android guest gets the real-time policies SCHED_FIFO and SCHED_RR. |
| `pkg/sentry/syscalls/linux/sys_socket_xplat.go` | recvMsgXplat wraps upstream RecvMsg for packet AF_UNIX sockets. |
| `pkg/sentry/syscalls/linux/sys_sysinfo_xplat.go` | sysinfoXplat implements Linux syscall sysinfo(2) using the per-sandbox MemoryFile accounting and configured memory limit of t.Kernel(). |
| `pkg/sentry/syscalls/linux/sys_syslog_xplat.go` | Commands of syslog(2) beyond \_SYSLOG_ACTION_READ_ALL and \_SYSLOG_ACTION_SIZE_BUFFER from include/linux/syslog.h. |
| `pkg/sentry/syscalls/linux/sys_timerfd_xplat.go` | The sandbox never sleeps, so an alarm clock equals its base clock. |
| `pkg/sentry/syscalls/linux/sys_uname_xplat.go` | unameXplat implements Linux syscall uname. |
| `pkg/sentry/syscalls/linux/table_xplat.go` | init binds the gvx syscall entry points into AMD64 and ARM64 after linux64.go registers the upstream tables, keeping the upstream syscall files pristine. |
| `pkg/sentry/time/calibrated_clock_darwin.go` | HostMonotonicNanoseconds returns calibrated monotonic nanoseconds on macOS. |
| `pkg/sentry/time/calibrated_clock_windows.go` | HostMonotonicNanoseconds returns calibrated QueryPerformanceCounter nanoseconds on Windows. |
| `pkg/sentry/time/clock_darwin.go` | clockUptimeRaw is CLOCK_UPTIME_RAW from &lt;time.h&gt;. |
| `pkg/sentry/time/clock_darwin_amd64.s` | No file comment. |
| `pkg/sentry/time/clock_darwin_arm64.s` | No file comment. |
| `pkg/sentry/time/guest_clock_xplat.go` | GuestCounterDomain maps host hardware counters into a per-sandbox guest counter domain (for example, Windows WHPX virtual TSC or macOS HVF CNTVCT_EL0 domains). |
| `pkg/sentry/time/prime_amd64_xplat.go` | knownCounterFrequency returns 0 on amd64 because RDTSC frequency is measured from host clock samples rather than read from a fixed system register. |
| `pkg/sentry/time/prime_arm64_xplat.go` | knownCounterFrequency returns the architectural counter rate from CNTFRQ_EL0. |
| `pkg/sentry/time/prime_xplat.go` | PrimedCalibratedClocks primes VDSO clock calibration at startup and guards calibrated reads against counter jumps across host suspend. |
| `pkg/sentry/time/suspend_linux_xplat.go` | defaultHostSuspendBounds returns bracketed lower and upper bounds on Linux cumulative host suspend time (CLOCK_BOOTTIME - CLOCK_MONOTONIC). |
| `pkg/sentry/time/suspend_other_xplat.go` | defaultHostSuspendBounds is nil on non-Linux hosts where GuestCounterDomain or sleep-pausing counters track host suspend drift. |
| `pkg/sentry/time/tsc_darwin_arm64.go` | libSystem exports uint64_t mach_absolute_time(void). |
| `pkg/sentry/time/tsc_windows.go` | qpcFrequency returns the QueryPerformanceCounter frequency in Hz. |
| `pkg/sentry/usage/memory_xplat.go` | NewMemoryLocked returns an accounting that no file backs. |
| `pkg/sentry/vfs/file_description_xplat.go` | SupportsFallocateModes reports whether the implementation validates nonzero modes. |
| `pkg/sentry/vfs/filesystem_type_xplat.go` | FilesystemTypes returns a copy of every registered filesystem type keyed by its registered name. |
| `pkg/sentry/vfs/filesystems_xplat.go` | GetFilesystemsFunc is GetFilesystems for the file systems whose implementation satisfies match. |
| `pkg/sentry/vfs/mount_source_xplat.go` | MountSourceProvider is implemented by file systems that sit on a block device. |
| `pkg/sentry/vfs/xattr_xplat.go` | xattrSELinux is the extended attribute that holds the SELinux label of a file. |
| `pkg/sighandling/sighandling_darwin.go` | IgnoreChildStop sets the SA_NOCLDSTOP flag, causing child processes to not generate SIGCHLD when they stop. |
| `pkg/sync/futex_darwin.go` | XNU operation codes from bsd/sys/ulock.h. |
| `pkg/sync/futex_darwin_amd64.s` | No file comment. |
| `pkg/sync/futex_darwin_arm64.s` | No file comment. |
| `pkg/sync/futex_linux_xplat.go` | These are FUTEX_WAIT and FUTEX_WAKE with FUTEX_PRIVATE_FLAG from &lt;linux/futex.h&gt;. |
| `pkg/sync/futex_windows.go` | maxWaitMillis is the largest finite WaitOnAddress timeout. |
| `pkg/sync/futex_xplat.go` | FutexWait, FutexWake and FutexWakeAll expose the host's native word-wait primitive. |
| `pkg/syserr/host_darwin.go` | No file comment. |
| `pkg/syserr/host_windows.go` | No file comment. |
| `pkg/syserr/linux_errno_xplat.go` | linuxErrnoErrors maps a Linux errno to the Error that newWithHost registered for it. |
| `pkg/tcpip/keepalive_xplat.go` | TCPKeepaliveDefaultsOption is used by SetTransportProtocolOption and TransportProtocolOption to set or get the keepalive parameters that new TCP endpoints of a stack start with. |
| `pkg/tcpip/link/tun/mq_xplat.go` | This file implements IFF_MULTI_QUEUE attachment limits, TUNSETQUEUE attach and detach transitions, and Linux-compatible poll readiness for /dev/net/tun. |
| `pkg/tcpip/link/tun/vnet_xplat.go` | This file implements virtio-net header framing, partial checksum completion, and TCP GSO segmentation in software for /dev/net/tun IFF_VNET_HDR. |
| `pkg/tcpip/link/veth/save_restore_xplat.go` | Restore re-arms the shared packet backlog channel on a restored veth pair while leaving v.paused true (set by veth.afterLoad, with closed v.done). |
| `pkg/tcpip/network/arp/garp_xplat.go` | Gratuitous ARP handling and sender/target validation matching Linux net/ipv4/arp.c:arp_process() with arp_accept=0 and drop_gratuitous_arp. |
| `pkg/tcpip/network/internal/fragmentation/nat_reassembly_xplat.go` | ProcessOnIngress uses a separate reassembler for each private NAT pipe epoch. |
| `pkg/tcpip/network/ipv4/ipv4_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/tcpip/network/ipv4/local_delivery_xplat.go` | deliverForOtherNIC delivers a packet to the transport layer when its destination address belongs to another NIC of the stack. |
| `pkg/tcpip/network/ipv4/martian_xplat.go` | martianLoopbackState tracks per-NIC route_localnet settings inside the owning stack's extension state so endpoint and ipv4_state_autogen.go stay free of gvx-only fields while preserving ... |
| `pkg/tcpip/network/ipv6/local_delivery_xplat.go` | ownerOfOtherNICAddress returns the endpoint of another NIC that owns addr, or nil. |
| `pkg/tcpip/route_xplat.go` | Routing table identifiers. |
| `pkg/tcpip/stack/addrtype_xplat.go` | This file holds the NIC lookups for the iptables "addrtype" match. |
| `pkg/tcpip/stack/bridge_forward_xplat.go` | This file holds the forwarding decisions of a bridge. |
| `pkg/tcpip/stack/bridge_netfilter_xplat.go` | This file implements the br_netfilter behavior of Linux. |
| `pkg/tcpip/stack/conntrack_limits_xplat.go` | This file holds the knobs of the connection tracker that Linux exposes through /proc/sys/net/netfilter: the timeout of each connection state and the limit on the number of connections. |
| `pkg/tcpip/stack/conntrack_proto_xplat.go` | This file gives each tracked connection the timeout that Linux gives it. |
| `pkg/tcpip/stack/conntrack_xplat.go` | This file holds the gvx extension state, timeout hooks, admission hooks, and ctnetlink inspection methods for ConnTrack. |
| `pkg/tcpip/stack/ext_state_xplat.go` | stackExtState owns per-stack extension state so checkpoint and restore preserve ipset, netfilter recent tables, and bridge netfilter settings without cross-sandbox sharing. |
| `pkg/tcpip/stack/fib_xplat.go` | This file holds the policy routing of a stack: the routing rules, the lookup that applies them, and the insert and delete operations of a netlink client. |
| `pkg/tcpip/stack/forwarding_xplat.go` | SetForwardingDefault sets the forwarding setting that a NIC gets when it is created, for the protocol. |
| `pkg/tcpip/stack/hostaddr_xplat.go` | The reverse path check asks for each received packet whether the source address belongs to the host. |
| `pkg/tcpip/stack/iptables_target_xplat.go` | An InterfaceTarget is a Target that logs the interfaces of a packet. |
| `pkg/tcpip/stack/listening_ports_xplat.go` | BoundEndpoint identifies a local transport endpoint registered in a Stack. |
| `pkg/tcpip/stack/local_route_xplat.go` | Local routes (RTN_LOCAL) deliver packets to this host whatever their destination address. |
| `pkg/tcpip/stack/nat_bandwidth_xplat.go` | NATRelayOwner identifies packets and endpoints of one private NAT stack. |
| `pkg/tcpip/stack/neighbor_gc_xplat.go` | This file limits dynamic entries in neighbor tables as neigh_alloc and neigh_forced_gc in Linux net/core/neighbour.c do. |
| `pkg/tcpip/stack/neighbor_xplat.go` | NeighborLookup returns the entry for addr in the neighbor table of a NIC. |
| `pkg/tcpip/stack/nic_linkinfo_xplat.go` | Lightweight, allocation-free NIC link-layer metadata lookups for AF_PACKET getsockname(2), recvfrom(2), sendto(2), and PACKET_RX_RING framing. |
| `pkg/tcpip/stack/nic_mtu_xplat.go` | Linux stops IPv6 on a link whose MTU is below IPV6_MIN_MTU (1280): the notifier addrconf_notify removes the IPv6 addresses and the IPv6 routes of the link, and the link accepts no IPv6 address until ... |
| `pkg/tcpip/stack/preserve_restore_xplat.go` | PauseLinkEndpoints pauses background workers of link endpoints that implement PausableLinkEndpoint. |
| `pkg/tcpip/stack/proxyarp_xplat.go` | ProxyARPPolicy tells whether a NIC answers ARP requests for addresses that the host routes to another NIC. |
| `pkg/tcpip/stack/route_xplat.go` | weakHostRouteRLocked finds the route for a reply of a forwarding stack, when the NIC that FindRoute got does not own localAddr. |
| `pkg/tcpip/stack/rpfilter_xplat.go` | RPFilterPolicy returns the reverse path settings of a NIC. |
| `pkg/tcpip/stack/stack_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/tcpip/stack/tablecount_xplat.go` | All routing tables share one list of routes, so a lookup in a table that has no route would still read the whole list. |
| `pkg/tcpip/stdclock_unix_xplat.go` | hostTicks returns zero. |
| `pkg/tcpip/stdclock_windows.go` | qpcFrequency returns the frequency of QueryPerformanceCounter in Hz. |
| `pkg/tcpip/stdclock_xplat.go` | hostClock implements Clock with a monotonic source that keeps sub-millisecond resolution on hosts where time.Since reads a coarse interrupt clock. |
| `pkg/tcpip/tcpip_xplat_state_autogen.go` | automatically generated by stateify. |
| `pkg/tcpip/transport/internal/network/packet_owner_xplat.go` | PacketOwner returns the current owner of transmitted packets. |
| `pkg/tcpip/transport/tcp/accept_route_xplat.go` | findReplyRouteFor is upstream findReplyRoute plus the listener's SO_MARK and SO_BINDTODEVICE, so SYN-ACKs follow policy routing like other replies. |
| `pkg/tcpip/transport/tcp/icmp_error_xplat.go` | failConnecting moves a connecting endpoint to the error state after an ICMP error. |
| `pkg/tcpip/transport/tcp/keepalive_xplat.go` | setKeepaliveDefaults sets the keepalive parameters that new endpoints start with. |
| `pkg/tcpip/transport/tcp/relay_owner_xplat.go` | NATRelayOwner identifies a private NAT endpoint. |
| `pkg/tcpip/transport/tcp/save_restore_xplat.go` | FreezeSave stops incoming segment queueing before any endpoint resets connections during checkpoint. |
| `pkg/tcpip/transport/udp/relay_owner_xplat.go` | NATRelayOwner identifies an endpoint created by the private NAT relay. |
| `runsc/boot/filter/config/nvproxy_filters_xplat.go` | No file comment. |
| `runsc/boot/filter/config/nvproxy_stub_xplat.go` | No file comment. |
