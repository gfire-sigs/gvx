# Standalone CLI Implementation: `pkg/rungvx`

This specification describes `pkg/rungvx`, the implementation of the `rungvx` command line. It maps every subcommand to its function and file. It maps every `rungvx run` flag to its target `gvx.Config` fields.

---

## 1. Purpose and Scope

`cmd/rungvx` is a thin entrypoint that calls `rungvx.Main`. The extended binary in `ext/cmd/rungvx` calls `rungvx.MainWithPlugins` with the plugins that its build tags select. [`cli.md`](../cli.md) defines the flags and their user-facing semantics; this specification is the map from behavior to code.

`pkg/rungvx` never imports Sentry or `pkg/hostlockdown`. [`architecture.md` Section 2.1](../architecture.md#21-layered-subsystem-map-and-import-directionality) states its permitted imports.

---

## 2. Design and Invariants

`pkg/rungvx` is a registry of independent commands and a thin wrapper around `pkg/gvx`. The subsections below cover dispatch, flag-to-sandbox startup, and control subcommands.

### 2.1 Command Registry and Dispatch

Each subcommand registers itself in an `init` function through `register(command{...})` in `main.go`. The registry holds 43 primary names and 4 aliases: `snapshot`, `resume`, `pf`, and `uf`. Section 4.2 lists every entry.

Before normal dispatch, a leading `__unix-forward-helper` argument runs the internal `--unix-forward` helper process (`main.go`, `unix_forward.go`). Otherwise, `executeCLIWithPlugins` in `main.go` dispatches on the first argument in order:

1. `help`, `-h`, or `--help` prints usage text.
2. `-version`, `--version`, or `-V` runs `version`.
3. A registered subcommand name runs that command.
4. `findPluginCommand` matches a `CommandPlugin`'s `PluginCommand` name or alias.
5. A leading `-` implies `run`, making the `run` subcommand optional.
6. Any other value prints `unknown subcommand` and exits with code `2`.

`flagparse.go` rewrites `argv` before `flag.Parse`. `normalizeRunArgs` expands short clusters such as `-itP` and attached values such as `-eKEY=VAL` before `--` or the first positional target. `normalizeCommandArgs` also lifts flags ahead of positional arguments in management commands.

### 2.2 From Flags to a Sandbox

`run` and `restore` share one flag set. `registerSandboxFlags` in `run_flags.go` registers it, and `buildBaseConfig` copies the values into `gvx.Config`. Section 4.3 maps each flag to its destination.

> [!IMPORTANT]
> Bind the control listener before `gvx.New`. The lockdown that `gvx.New` applies rejects every later socket bind.

`runSubcommandWithPlugins` in `run.go` executes these steps in order:

1. Parses arguments and resolves the image or ELF target (`parseRunArgsWithPlugins`, `resolveRunTarget`).
2. Calls `bindControlSocket` to bind the control listener via `control.Listen`.
3. Starts the pre-lockdown `--unix-forward` helper process.
4. Calls `gvx.New` and defers `Sandbox.Close`.
5. Calls `startSandboxControl` to serve `gvx-ctrl/2` in a goroutine.
6. Calls `Sandbox.Run`, then `ShutdownControl` with a 5-second drain.

`restore` in `restore.go` performs the same steps around `gvx.Restore`. It omits `--entrypoint` and `--cpu-profile`, and adds `--serve` and `--attach-bind`.

### 2.3 Control Subcommands Are Clients

The control subcommands never enter a sandbox in-process. `control_client.go` dials the control socket with the shared target flags `-S`, `-n`, `--token`, `--token-file`, and `--timeout`.

`controlErrorExitCode` maps `UNAUTHORIZED`, `FORBIDDEN_BY_POLICY`, and `LOCKDOWN_DENIED` to exit code `126` and every other error to `1`. [`control-protocol.md`](../control-protocol.md) specifies the wire protocol and the lockdown compatibility matrix.

---

## 3. Component Limits

Consult [`cli.md`](../cli.md#7-summary-of-differences-from-docker) for the behavior that differs from Docker; the invariants below apply specifically to `pkg/rungvx`:

- **Compatibility flags**: `-i` and `--rm` are no-ops. `-d` fails with a usage error because `run` keeps no background container.
- **Help spelling**: `-h` sets the guest hostname on `run` and `restore`. Pass `--help` to print the usage.
- **Extension flags**: The `-gpu` flags come from the plugin in `ext/extensions/gpu`. Only a build with `-tags ext_gpu` or `-tags ext_all` includes them.

---

## 4. Implementation Map

The three tables below map files, subcommands, and `rungvx run` flags. `go test ./pkg/rungvx` verifies that the subcommand and flag tables cover every registered entry, handler function, and registration file. For single-field rows with boolean, string, integer, or duration destinations, the test sets each flag to a probe value and compares the resulting field. The value comparison skips flags that reject the probe value (such as platform names), non-scalar destinations, and multi-field rows.

### 4.1 Files

This table maps each file in `pkg/rungvx` to its role.

| File(s) in `pkg/rungvx/` | Role |
| :--- | :--- |
| `main.go` | `Main`, `MainWithPlugins`, the command registry, dispatch, and usage output. |
| `plugin.go` | `CLIPlugin`, `CommandPlugin`, and `PluginCommand`: the compile-time hooks for flags, configuration, and subcommands. |
| `flagparse.go` | `argv` normalization before `flag.Parse`: short clusters, attached values, and flag order. |
| `run.go`, `run_flags.go` | `run`, target and command resolution, privilege resolution, control socket binding, the shared flag set, and `buildBaseConfig`. |
| `restore.go` | `restore` (alias `resume`), `--serve`, `--attach-bind`, and the call to `gvx.Restore`. |
| `checkpoint.go` | `checkpoint` (alias `snapshot`): v2, streamed tar, and legacy v1 requests over the control socket. |
| `tune.go` | `tune list` and the `--tune` and `--tune-file` flags. |
| `envfile.go` | `-e` entries and Docker `--env-file` lines as `KEY=VALUE` strings. |
| `exec.go`, `pause.go`, `update.go`, `ops_cmd.go` | The control subcommands: `exec`, `pause`, `unpause`, `update`, `status`, `sandbox`, `stats`, `top`, `kill`, `stop`, `dmesg`, `events`, `ping`, and `debug`. |
| `control_client.go` | Shared target flags, endpoint resolution, dial, exit codes, and size formatting for control subcommands. |
| `port.go`, `unix_forward.go`, `net_policy.go` | `port`, `port-forward`, `unix-forward` with its hidden helper process, and `net-policy`. |
| `mount_cmd.go`, `mount_watch.go`, `mount_watch_unix.go`, `mount_watch_darwin.go`, `mount_watch_linux.go`, `mount_watch_other.go` | `mount` and the `mount serve` host watcher that polls watched paths under `os.Root`. |
| `cp.go` | `cp` and `export`: tar streams through `fs.export` and `fs.import` with host-side path validation. |
| `imagecmd.go`, `image_group.go`, `images.go`, `inspect.go` | Shared image flags, the `image` group, `images`, and `inspect`. |
| `pull.go`, `push.go`, `push_auth_unix.go`, `push_auth_other.go`, `rmi.go`, `tag.go`, `save.go`, `load.go`, `login.go` | The registry and store commands: `pull`, `push`, `rmi`, `tag`, `save`, `load`, `login`, and `logout`. |
| `volume.go`, `system.go` | The `volume` and `system` groups and the top-level `info`. |
| `format.go`, `template_eval.go` | `--format` output as table, JSON, or Go template, and the template evaluator without `text/template`. |
| `completion.go` | `completion` and the embedded bash, zsh, fish, and PowerShell scripts. |
| `version.go`, `license.go`, `stub.go` | `version`, `license` with the embedded notice file, and `stub` through `gvx.ProbeStub`. |
| `licenses/` | `THIRD_PARTY_LICENSES.txt`, the notice file that `license` prints. `go run ./tools/licenses -check` keeps it current. |
| `umask_linux.go`, `umask_other_unix.go`, `umask_windows.go` | `hostProcessUmask` for `--umask=host` on each host OS. |
| Tests | `pkg/rungvx/*_test.go`, `e2e/`. |

### 4.2 Subcommands

This table maps every registered subcommand to its implementing function and file in `pkg/rungvx/`.

| Subcommand | Implementing Function | File in `pkg/rungvx/` |
| :--- | :--- | :--- |
| `run` | `runSubcommandWithPlugins` | `run.go` |
| `restore` (`resume`) | `restoreSubcommandWithPlugins` | `restore.go` |
| `checkpoint` (`snapshot`) | `checkpointSubcommand` | `checkpoint.go` |
| `exec` | `execSubcommand` | `exec.go` |
| `pause`, `unpause` | `pauseSubcommand`, `unpauseSubcommand` | `pause.go` |
| `update` | `updateSubcommand` | `update.go` |
| `status`, `sandbox` | `statusSubcommand`, `sandboxGroupSubcommand` | `ops_cmd.go` |
| `stats`, `top` | `statsSubcommand`, `topSubcommand` | `ops_cmd.go` |
| `kill`, `stop` | `killSubcommand`, `stopSubcommand` | `ops_cmd.go` |
| `dmesg`, `events` | `dmesgSubcommand`, `eventsSubcommand` | `ops_cmd.go` |
| `ping`, `debug` | `pingSubcommand`, `debugSubcommand` | `ops_cmd.go` |
| `pull`, `push` | `pullSubcommand`, `pushSubcommand` | `pull.go`, `push.go` |
| `images`, `inspect` | `runImagesCommand`, `runInspectCommand` | `images.go`, `inspect.go` |
| `tag`, `rmi` | `tagSubcommand`, `rmiSubcommand` | `tag.go`, `rmi.go` |
| `save`, `load` | `saveSubcommand`, `loadSubcommand` | `save.go`, `load.go` |
| `image` | `imageGroupSubcommand` | `image_group.go` |
| `login`, `logout` | `loginSubcommand`, `logoutSubcommand` | `login.go` |
| `cp`, `export` | `cpSubcommand`, `exportSubcommand` | `cp.go` |
| `mount` | `mountGroupSubcommand` | `mount_cmd.go` |
| `volume` | `volumeGroupSubcommand` | `volume.go` |
| `net-policy` | `netPolicySubcommand` | `net_policy.go` |
| `port`, `port-forward` (`pf`) | `portGroupSubcommand`, `portForwardSubcommand` | `port.go` |
| `unix-forward` (`uf`) | `unixForwardSubcommand` | `unix_forward.go` |
| `system`, `info` | `systemGroupSubcommand`, `systemInfoSubcommand` | `system.go` |
| `tune` | `tuneSubcommand` | `tune.go` |
| `completion`, `stub` | `completionSubcommand`, `stubSubcommand` | `completion.go`, `stub.go` |
| `license`, `version` | `licenseSubcommand`, `versionSubcommandWithPlugins` | `license.go`, `version.go` |

### 4.3 `rungvx run` Flags

`registerSandboxFlags` in `run_flags.go` registers every row unless the file column names another file. Each destination names a `gvx.Config` field in `pkg/gvx/config.go`. `rungvx restore` uses the same flag set without `--entrypoint` and `--cpu-profile`, and adds `-serve` and `-attach-bind` in `pkg/rungvx/restore.go`.

| Flag | Destination | Registered in `pkg/rungvx/` |
| :--- | :--- | :--- |
| `--backend`, `--platform` | `Platform` | `run_flags.go` |
| `--platform linux/ARCH`, `--arch` | `Architecture` | `run_flags.go` |
| `--cpu-profile` | `CPUProfile`. Only `run` registers it. | `run_flags.go` |
| `--allow-unconfined-systrap` | `AllowUnconfinedSystrap` | `run_flags.go` |
| `-io-uring` | `IOUring.Enabled` | `run_flags.go` |
| `-nftables` | `NFTables` | `run_flags.go` |
| `-protect-init` | `ProtectInit` | `run_flags.go` |
| `-net`, `--network` | `NetworkMode`, `IsolateLAN`, `NetworkPolicy`, `NetworkBandwidth`, `WireGuardConfigPath`, and `LinkConn` (via `run.go` and `restore.go` for `link,layer=l3,socket=PATH`) | `run_flags.go` |
| `--link-nic` | `ExtraLinks` (via `run.go` and `restore.go` for `name=NAME,socket=PATH[,mtu=N]`) | `run_flags.go` |
| `-isolate-lan` | `IsolateLAN` (deprecated; use `-net=nat,isolate-lan`) | `run_flags.go` |
| `--net-tx-bps`, `--net-rx-bps` | `NetworkBandwidth.TXBPS`, `NetworkBandwidth.RXBPS` (deprecated on `run` and `restore`; use `-net=nat,tx-bps=N,rx-bps=N`) | `run_flags.go` |
| `--nat-policy-file` | `NetworkPolicy` (deprecated; use `-net=nat,policy=FILE`) | `run_flags.go` |
| `--net-raw`, `--allow-packet-socket-write`, `--allow-suid` | `NetRaw`, `AllowPacketSocketWrite`, `AllowSUID` | `run_flags.go` |
| `--privileged` | Defaults of `NetRaw`, `AllowPacketSocketWrite`, and `AllowSUID` | `run_flags.go` |
| `-wg-conf`, `-wg-config` | `WireGuardConfigPath` (deprecated; use `-net=wg,conf=FILE`) | `run_flags.go` |
| `--host-dns` | `HostDNSServers` | `imagecmd.go` |
| `--dns-stub` | `DNSStubAddrs` | `run_flags.go` |
| `-p`, `--publish` | `PortForwards` | `run_flags.go` |
| `-P`, `--auto-publish`, `--auto-publish-addr` | `PublishAll`, `AutoPublishPorts`, `AutoPublishAddr` | `run_flags.go` |
| `--dynamic-ports`, `--dynamic-ports-addr` | `DynamicPorts`, `DynamicPortAddrs` | `run_flags.go` |
| `--unix-forward` | `UnixForwards` | `run_flags.go` |
| `-image`, `-bin` | `OCIImage`, `BinaryPath` | `run_flags.go` |
| `--workspace`, `--ro` | `WorkspacePath`, `WorkspaceReadOnly` | `run_flags.go` |
| `-w`, `--workdir` | `WorkDir` | `run_flags.go` |
| `-cache-dir`, `-volume-dir`, `-keep-blobs` | `OCICacheDir`, `VolumeDir`, `OCIKeepBlobs` | `run_flags.go` |
| `-registry-url`, `--pull` | `RegistryBaseURL`, `PullPolicy` | `run_flags.go` |
| `--host-ca-certs` | `HostCACerts` | `run_flags.go` |
| `--read-only`, `-rootfs-volume` | `ReadOnlyRoot`, `RootVolume` | `run_flags.go` |
| `-android-devices` | `AndroidDevices` | `run_flags.go` |
| `-v`, `--volume`, `--mount`, `--tmpfs` | `Mounts` | `run_flags.go` |
| `--lockdown` | `DisableHostLockdown` (inverted) | `run_flags.go` |
| `-t`, `--it` | `TTY` | `run_flags.go` |
| `-e`, `--env`, `--env-file` | `Envv` | `run_flags.go` |
| `--entrypoint` | `Entrypoint`, `EntrypointSet`. Only `run` registers it. | `run_flags.go` |
| `-u`, `--user` | `User` | `run_flags.go` |
| `--umask` | `Umask` | `run_flags.go` |
| `-h`, `--hostname` | `Hostname` | `run_flags.go` |
| `--name` | `Name` | `run_flags.go` |
| `-m`, `--memory`, `--cpus`, `--pids-limit` | `Resources.MemoryBytes`, `Resources.CPUMillis`, `Resources.PidsLimit` | `run_flags.go` |
| `--tune`, `--tune-file` | `Tuning` | `tune.go` |
| `-checkpoint-dir` | `CheckpointDir` | `run_flags.go` |
| `-S`, `--control-socket`, `--control` | `ControlListener`, `CheckpointListener`, `ControlToken` | `run_flags.go` |
| `--control-token-file` | `control.ListenOptions.TokenFile`, not a `gvx.Config` field | `run_flags.go` |
| `--control-policy`, `--control-disable` | `ControlPolicy`, `ControlDisable` | `run_flags.go` |
| `--allow-volume-attach`, `--allow-bind-attach` | `AllowVolumeAttach`, `AllowBindAttach` | `run_flags.go` |
| `-i`, `--rm`, `-d` | No destination: `-i` and `--rm` change nothing, and `-d` fails | `run_flags.go` |
| `-gpu`, `-gpu-renderer`, `-gpu-memory-limit` | `Extensions`, through `CLIPlugin.ApplyConfig` | `ext/extensions/gpu/plugin.go` |
