module z.gfire.dev/gvx/ext/workers/gpu-renderer-windows

go 1.27.5

require (
	github.com/ironpark/ggfx v0.0.0
	golang.org/x/sys v0.51.0
	z.gfire.dev/gvx v0.0.0
	z.gfire.dev/gvx/ext v0.0.0
)

require (
	github.com/distribution/reference v0.6.0 // indirect
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/gogpu/naga v0.22.8 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/opencontainers/go-digest v1.0.0 // indirect
	github.com/opencontainers/image-spec v1.1.1 // indirect
	golang.org/x/arch v0.32.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	golang.zx2c4.com/wireguard v0.0.0-20261006164505-2631ce99a06f // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace (
	github.com/ironpark/ggfx => github.com/rabbitson87/ggfx v0.0.0-20261221115251-36e4083521cd
	z.gfire.dev/gvx => ../../..
	z.gfire.dev/gvx/ext => ../..
)
