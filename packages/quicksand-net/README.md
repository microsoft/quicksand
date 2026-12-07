# Quicksand Net

Host-side userspace network stack and firewall for [Quicksand](https://github.com/microsoft/quicksand) sandboxes, built on gVisor's `netstack`. It is installed automatically with `quick-sandbox` (and `quicksand-core` on supported platforms) and controlled via `Sandbox(network=...)` and `sb.network`.

## Platforms

Prebuilt wheels are published for:

| OS | Architectures | Notes |
|----|---------------|-------|
| Linux | `x86_64`, `aarch64` | `manylinux_2_17` and `musllinux_1_1` |
| macOS | `arm64`, `x86_64` | `universal2` (macOS 13.0+; covers Apple Silicon and Intel Macs, whereas `quicksand-qemu` is Apple-Silicon-only) |
| Windows | `AMD64`, `ARM64` | Native wheels |

## Building from source

Requires Go 1.27.3 on `PATH` (or Go 1.21+ with network access so `GOTOOLCHAIN=auto` downloads Go 1.27.3; macOS 13.0+ minimum):

```bash
pip install ./packages/quicksand-net
```

For local tests and rebuilds:

```bash
cd packages/quicksand-net
go test -race ./...
python -c "import quicksand_net; quicksand_net.build_binary()"
```

## Documentation

- [Network and Isolation (User Guide)](https://microsoft.github.io/quicksand/user-guide/07-network-and-isolation)
- [Network and Isolation (Under the Hood)](https://microsoft.github.io/quicksand/under-the-hood/07-network-and-isolation)

## License

`MIT AND Apache-2.0 AND BSD-3-Clause` — MIT for the Python wrapper and Go entrypoint; bundled wheels include Go standard library and third-party Go dependencies (including gVisor under Apache-2.0 and BSD-3-Clause packages; see `licenses/` and `SOURCES.md` inside each wheel).
