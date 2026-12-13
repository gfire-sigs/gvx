# Community Ecosystem

Independent open-source projects build desktop applications, CLI wrappers, AI agent sandboxes, and build tools on top of `gvx` and `pkg/gvx`. The `gvx` maintainers do not own or audit these external repositories.

## Projects Built with `gvx`

These active projects embed `pkg/gvx` or wrap `rungvx` in their main execution paths.

| Project | Category | Integration | Summary |
| :--- | :--- | :--- | :--- |
| [GVX Desktop](https://github.com/ironpark/gvx-desktop) | Desktop GUI | Embeds `z.gfire.dev/gvx` | Graphical container manager for macOS and Windows without a background VM. |
| [ashore](https://github.com/iwanhae/ashore) | Docker Engine | Embeds `pkg/gvx` | Drop-in Docker Engine replacement on macOS running `dockerd` in `gvx` with a menu bar app. |
| [dalimbot](https://github.com/gosuda/dalimbot) | AI Agent Sandbox | Embeds `pkg/gvx` | Self-hosted Go agent platform giving each AI agent an isolated Linux desktop worker. |
| [go-exiftool-wasm](https://github.com/lbe/go-exiftool-wasm) | Build Tooling | Embeds `pkg/gvx` | Uses `gvx` as an isolated sandbox runner during `zeroperl-update` asset builds. |

## Adding Your Project

Submit a pull request to list an open-source project that uses `gvx` or `pkg/gvx` in production or active development.

1. Fork `gfire-sigs/gvx` and edit [`docs/ecosystem.md`](ecosystem.md).
2. Add one table row with the project link, category, integration type, and a one-sentence description.
3. Run `go run ./tools/upstream -mode=doccheck` to verify all links before opening the pull request.
