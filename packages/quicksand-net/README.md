# quicksand-net

Bundled host-side userspace network stack binary (`quicksand-net`) built on gVisor's `pkg/tcpip` (`netstack`).

For every sandbox with a NIC attached (`network=NetworkPolicy(...)`, including the default deny-all `NetworkPolicy()`; everything except `network=False`), Quicksand attaches QEMU's guest NIC to `quicksand-net` over `-netdev stream`, enforcing host-side ordered egress allowlists/denylists, built-in `PUBLIC`/`LAN` IP-range targets, fake-IP domain binding with optional `cidrs=` IP scoping, TLS SNI / HTTP Host fronting checks, always-on SSRF/IMDS/loopback protection, DNS filtering, source-CIDR-filtered ingress, SMB mounts, and guest-to-host forwards without root privileges on macOS, Linux, and Windows.

## Platform support

Prebuilt wheels are published for Linux (`x86_64`, `aarch64` — `manylinux_2_17` + `musllinux_1_1`), macOS (`arm64` and `x86_64` `universal2`, macOS 13.0+), and Windows (`AMD64`, `ARM64`). Bundled `quicksand-qemu` remains Apple-Silicon-only on macOS, while `quicksand-net` ships as a `universal2` wheel covering both Apple Silicon and Intel Macs. Releases publish wheels only; on supported Linux, macOS 13.0+, or Windows environments without a matching prebuilt wheel, build from a git or local source checkout with Go 1.27.3 on `PATH` (or Go 1.21+ with network access so `GOTOOLCHAIN=auto` downloads Go 1.27.3 automatically; source builds carry the same macOS 13.0+ minimum):

```bash
pip install 'git+https://github.com/microsoft/quicksand.git#subdirectory=packages/quicksand-net'
```

## Local development

```bash
cd packages/quicksand-net
go test -race ./...
python -c "import quicksand_net; quicksand_net.build_binary()"
```
