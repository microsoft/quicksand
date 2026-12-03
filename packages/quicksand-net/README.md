# quicksand-net

Bundled host-side userspace network stack binary (`quicksand-net`) built on gVisor's `pkg/tcpip` (`netstack`).

When `SandboxConfig.network_policy` is configured, Quicksand attaches QEMU's guest NIC to `quicksand-net` over `-netdev stream` instead of SLIRP, enforcing host-side egress allowlists/denylists, fake-IP domain binding, TLS SNI / HTTP Host fronting checks, SSRF/IMDS private-network blocking, DNS filtering, and source-CIDR-filtered ingress without root privileges on macOS, Linux, and Windows.

## Platform support

Prebuilt wheels are published for Linux (`x86_64`, `aarch64`), macOS Apple Silicon (`arm64`), and Windows (`AMD64`, `ARM64`). On platforms without a prebuilt wheel (such as Intel macOS `x86_64`), install from source with Go 1.24+ available on `PATH`:

```bash
pip install --no-binary quicksand-net 'quick-sandbox[net]'
```

## Local development

```bash
cd packages/quicksand-net
go test -race ./...
CGO_ENABLED=0 go build -o quicksand_net/bin/quicksand-net ./cmd/quicksand-net
```
