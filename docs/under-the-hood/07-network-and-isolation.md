# Network and Isolation: Under the Hood

Companion to [Network and Isolation](../user-guide/07-network-and-isolation.md).

## Unified `quicksand-net` userspace network stack

Whenever the guest NIC is attached (any `NetworkPolicy`, including the default `NetworkPolicy.deny_all()`), Quicksand attaches QEMU's guest NIC to the host-side `quicksand-net` sidecar over `-netdev stream` (bundled in `quicksand-qemu`, or requires QEMU 7.2+ with system QEMU; see [Installation](01-installation.md)):

```python
from quicksand import UbuntuSandbox

UbuntuSandbox()  # network=NetworkPolicy.deny_all() by default
```

```bash
# Any NetworkPolicy (default deny-all, PUBLIC, LAN, ALLOW_ALL, or custom rules):
# Unix (macOS/Linux):
-netdev stream,id=net0,addr.type=unix,addr.path=/tmp/.../net.sock \
-device virtio-net-device,netdev=net0

# Windows:
-netdev stream,id=net0,addr.type=inet,addr.host=127.0.0.1,addr.port={port} \
-device virtio-net-pci,netdev=net0
```

```python
UbuntuSandbox(network=False)
```

```bash
# network=False:
-nic none
```

`quicksand-net` runs unprivileged in userspace on top of gVisor's `pkg/tcpip` (`netstack`) and established Go libraries (stdlib `crypto/tls`, `net/http`, `net.Dialer{ControlContext}`, `github.com/miekg/dns`, and `golang.org/x/sys/unix`) rather than custom protocol parsers.

### Address map

The virtual guest subnet is `10.0.2.0/24`:

| Address | Role |
|---|---|
| `10.0.2.15` | Guest VM IP |
| `10.0.2.2` | Virtual gateway (routing only; **not** a host loopback alias) |
| `10.0.2.3:53` | Built-in DNS server (UDP + TCP fallback) |
| `10.0.2.100:445` | CIFS mount tunnel to `quicksand-smb` (Unix socket on macOS/Linux, loopback TCP on Windows) |
| `10.0.2.101` | Default `Guest` address for `Forward(Guest(...), Host(...))` |
| `198.18.0.0/15` | Synthetic Fake-IP pool allocated for allowed DNS hostnames |

Unlike QEMU SLIRP, `10.0.2.2` does **not** alias host `127.0.0.1`. Unregistered destinations inside `10.0.2.0/24` always fail closed.

### DNS & L7 inspection

- **Host resolution (`CGO_ENABLED=0`)**: Built-in `miekg/dns` on `10.0.2.3:53` resolves via Go's `net.DefaultResolver` — the OS resolver on macOS/Windows, and pure-Go `/etc/hosts` + `/etc/resolv.conf` on Linux because prebuilt wheels compile with `CGO_ENABLED=0`. Oversized UDP responses set `TC` for TCP fallback on `10.0.2.3:53`.
- **Fake-IP allocation**: Allowed hostnames receive synthetic `198.18.0.0/15` `A` records and empty `AAAA` answers while the host dials real IPv4/IPv6 upstreams transparently (enabling live domain-policy changes and local Fake-IP `PTR` synthesis). Unallocated addresses in `198.18.0.0/15` fail closed. Connections to allocated Fake-IPs look up the mapped domain in the per-sandbox pool (no per-process attribution) and re-evaluate against the live policy.
- **DNS filtering & record types**: Disallowed queries — including on CIDR-only allowlists, to block DNS exfiltration — return `REFUSED`. Non-address records (`SRV`, `TXT`, `MX`, `NS`, `CNAME`, `PTR`) are permitted under `PUBLIC`/`LAN` allow rules; ambiguous "not found" resolver errors return empty `NOERROR` (`NODATA`) so `TXT`/`SRV`-only domains do not poison negative caches.
- **TLS SNI & ECH (`inspect_sni=True`, port 443)**: Domain-authorized flows parse TLS `ClientHello` via `crypto/tls` and fail closed if SNI is missing, unparsable, mismatched, or carries TLS Encrypted ClientHello (`0xfe0d`) — including ECH GREASE sent by browsers such as Chrome/BoringSSL, because `quicksand-net` cannot distinguish real ECH from ECH GREASE without terminating TLS. UDP/QUIC on ports 80 and 443 is blocked for flows requiring domain inspection.
- **HTTP/1.1 `Host` (`inspect_sni=True`, port 80)**: Verified on every request (including keep-alive) via `http.Server` + `httputil.ReverseProxy`, failing closed on `CONNECT`, `Upgrade`, or malformed requests. Because `quicksand-net` does not perform TLS MITM, it cannot inspect HTTP `Host`/`:authority` inside encrypted TLS (not a defense against inside-TLS CDN domain fronting across hosts sharing an allowed certificate/SNI).
- **Bypass & opt-out**: Flows matched by a CIDR or `PUBLIC`/`LAN` rule (not preceded by a domain rule) bypass L7 domain inspection. Setting `inspect_sni=False` allows ECH / ECH GREASE and QUIC, falling back to Fake-IP DNS-to-connection binding only.

### Fail-closed destinations & anti-rebinding

- **Policy presets**: Default `NetworkPolicy.deny_all()` has empty rule lists — blocking all outbound egress while keeping SMB (`10.0.2.100:445`), the guest agent forward, and declared `Forward(...)` tunnels open. `NetworkPolicy.public()` (`Egress.allow(PUBLIC)`) opens globally routable TCP/UDP; `NetworkPolicy.lan()` opens RFC 1918 and IPv6 ULA (`fc00::/7`); `NetworkPolicy.allow_all()` (`Egress.allow(PUBLIC, LAN)`) opens both.
- **Always fail-closed CIDRs**: Even under `NetworkPolicy.allow_all()`, the following destinations fail closed unless matched by an explicit CIDR rule or `Egress.allow(..., cidrs=...)`:
  - Host loopback & unspecified: `127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::` (and IPv4-mapped / NAT64 forms)
  - Link-local & cloud IMDS: `169.254.0.0/16`, `fe80::/10`, `169.254.169.254`, `168.63.129.16`
  - Unregistered guest subnet targets in `10.0.2.0/24` (including `10.0.2.2`)
- **Anti-SSRF, DNS rebinding, & `cidrs=` pinning**: Domain rules without explicit `cidrs=` default to `PUBLIC`. `net.Dialer{ControlContext}` validates the resolved IP before `connect(2)` and dials that validated IP directly. Pin internal hostnames without opening raw LAN egress via `Egress.allow("db.internal", cidrs="10.0.0.0/8", ports=5432)` or `cidrs=LAN`.
- **NAT64 / DNS64 defense**: Embedded private IPv4 targets are blocked under `64:ff9b::/96`, automatically discovered RFC 7050 (`ipv4only.arpa.`) prefixes, and explicit `nat64_prefixes=[...]` (RFC 6052 `/32`, `/40`, `/48`, `/56`, `/64`, `/96`). On restricted DNS64 networks without `ipv4only.arpa.`, add a leading `Egress.deny("::/0")` to force IPv4-only dialing.
- **ICMP**: Handled locally within `10.0.2.0/24`; external ICMP echo (`ping`) is not proxied.

### Control API & resource limits

`quicksand-net` exposes a private authenticated Protocol v5 control API (verified via Unix peer credentials on macOS/Linux):

- **`PUT /state`** — atomically commits a full policy snapshot (up to **4 MiB** serialized JSON at startup and live update) from `sb.network.update(...)` or `sb.network.{egress, ingress}.*`, immediately revoking active egress and ingress flows that violate the new policy.
- **`POST` / `DELETE /forwards`** — manages runtime `sb.port_forwards` bindings.
- **`GET /events?since=N`** — streams structured audit events for `sb.network.events()`.
- **State persistence**: `sb.config` remains immutable; `sb.save()` captures live policy and forwards atomically from the sidecar. Because `quicksand-net` lives outside QEMU, `checkpoint()` / `revert()` (`savevm` / `loadvm`) does **not** roll back host network state — re-apply `sb.network.update(...)` after reverting if policy changed.

To prevent a single sandbox from exhausting host sockets or file descriptors, `quicksand-net` enforces bounded per-sandbox flow caps across all networked policies (including `Egress.allow(PUBLIC, LAN)`):

| Scope | Default cap | Overflow behavior | `sb.network.events()` reason |
|---|---|---|---|
| Outbound TCP egress | 512 concurrent flows | TCP RST (`r.Complete(true)`) | `"TCP egress flow limit reached"` |
| Outbound UDP egress | 256 concurrent 5-tuples (30 s idle hold) | Packet dropped | `"UDP egress flow limit reached"` |
| `Forward(Guest, Host)` | 128 concurrent TCP flows | TCP RST | `"guest forward flow limit reached"` |
| Internal SMB mount (`10.0.2.100:445`) | 64 dedicated TCP flows | TCP RST | `"SMB forward flow limit reached"` |
| Built-in DNS (`10.0.2.3:53`) | 64 concurrent workers / 64 TCP conns | `SERVFAIL` when busy; TCP `Accept()` backpressure | — |
| Per ingress listener | 256 TCP conns / 256 UDP peer sessions | TCP close / UDP drop | `"ingress TCP connection limit reached"` / `"ingress UDP session limit reached"` |

## Port forwarding and ingress

```python
UbuntuSandbox(
    network=NetworkPolicy(
        Ingress.allow("127.0.0.1/32", ports=80),
        Ingress.deny(ports=80),
    ),
    port_forwards=[Forward(Host(8080), Guest(80)), Forward(Host("0.0.0.0", 8443), Guest(443))],
)
```

Port wiring (`Forward`) and inbound filtering (`Ingress`) are decoupled:

- **Listeners (`Forward`)**: Each `Forward(Host, Guest)` opens a TCP or UDP host listener managed by `quicksand-net` (including ephemeral `Host(0)`). IPv4 binds (`0.0.0.0`, `127.0.0.1`) use `tcp4`/`udp4` and IPv6 binds (`::`, `::1`) use `tcp6`/`udp6` (`IPV6_V6ONLY`), so `0.0.0.0` and `::` can coexist on the same port. Use `await` with `sb.port_forwards.add()`, `list()`, `remove()`, and `clear()`. Only `add()` also supports `async with` for a temporary forward.
- **Filtering (`Ingress`)**: Rules evaluate top-to-bottom by source CIDR, guest port, and protocol; unmatched callers on declared forwards are allowed unless a trailing `Ingress.deny(...)` rejects them (binding non-loopback `0.0.0.0` without `Ingress` rules logs a warning). Policy updates immediately revoke disallowed active connections.

## Guest forwarding

```python
UbuntuSandbox(
    port_forwards=[Forward(Guest(3128), Host(8080))],
)
```

Each `Forward(Guest, Host)` intercepts guest TCP flows (default `10.0.2.101:<port>`) inside netstack and dials a fresh host-side TCP stream directly in Go — no per-connection helper subprocess.

Guest forwards work under `NetworkPolicy.deny_all()` and custom policies. The guest address must lie in `10.0.2.0/24` and avoid reserved addresses (`10.0.2.2`, `10.0.2.3`, `10.0.2.15`) and the SMB tunnel (`10.0.2.100:445`).

## Virtio network device

The device type depends on machine type:

| Machine | Device | Bus |
|---|---|---|
| `virt` (ARM64) | `virtio-net-device` | MMIO |
| `q35` (x86_64) | `virtio-net-pci` | PCI |

On x86_64 machines, an additional flag suppresses PXE boot:

```bash
-global virtio-net-pci.romfile=
```

This prevents QEMU from trying to load a PXE boot ROM, which would slow down boot and isn't needed.
