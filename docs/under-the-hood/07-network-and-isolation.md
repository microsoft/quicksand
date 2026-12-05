# Network and Isolation: Under the Hood

Companion to [Network and Isolation](../user-guide/07-network-and-isolation.md).

## Unified `quicksand-net` userspace network stack

Whenever networking is enabled (`NetworkPolicy.MOUNTS_ONLY`, `NetworkPolicy.FULL`, or a custom `NetworkPolicy([...])`), Quicksand attaches QEMU's guest NIC to the host-side `quicksand-net` sidecar over `-netdev stream` (included in bundled `quicksand-qemu`, or requires QEMU 7.2+ when using system QEMU):

```python
Sandbox(image="ubuntu")  # NetworkPolicy.MOUNTS_ONLY by default
```

```bash
# Enabled NetworkPolicy (MOUNTS_ONLY, FULL, or custom):
# Unix (macOS/Linux):
-netdev stream,id=net0,addr.type=unix,addr.path=/tmp/.../net.sock \
-device virtio-net-device,netdev=net0

# Windows:
-netdev stream,id=net0,addr.type=inet,addr.host=127.0.0.1,addr.port={port} \
-device virtio-net-pci,netdev=net0
```

```python
Sandbox(image="ubuntu", network=NetworkPolicy.NONE)
```

```bash
# NetworkPolicy.NONE:
-nic none
```

`quicksand-net` implements the virtual L2/L3/L4 network (`10.0.2.0/24`) in userspace on top of gVisor's `pkg/tcpip` (`netstack`). The guest sees the same virtual network layout:

- `10.0.2.15` — its own IP
- `10.0.2.2` — the virtual gateway
- `10.0.2.3` — DNS server (with Fake-IP allocation in `198.18.0.0/15` for domain-allowlisted hosts)
- `10.0.2.100:445` — CIFS mount tunnel (relayed to the host SMB server over a private Unix socket on macOS/Linux, or loopback TCP on Windows)

`NetworkPolicy.MOUNTS_ONLY` runs with `default_egress=DENY` and empty rules — blocking all outbound traffic while keeping the SMB mount tunnel (`10.0.2.100:445`), guest agent forward, and explicit `Forward(...)` tunnels open. `NetworkPolicy.FULL` runs with `default_egress=ALLOW`, `block_private=False`, and `inspect_sni=False`, forwarding TCP and UDP egress plus non-address DNS record types (`SRV`, `TXT`, `MX`, `NS`, `CNAME`, `PTR`) via Go's standard `net.DefaultResolver` and `github.com/miekg/dns` server/wire handling (with UDP TC truncation fallback to TCP DNS on `10.0.2.3:53` and local Fake-IP `PTR` synthesis). Because `quicksand-net` relies entirely on established libraries rather than custom protocol parsers (gVisor `pkg/tcpip`, Go `crypto/tls` `Server` + `GetConfigForClient` for TLS SNI / ECH inspection, Go `net/http` `http.Server` + `httputil.ReverseProxy` for HTTP/1.1 `Host` verification, Go stdlib `net.Dialer{ControlContext}` for Happy Eyeballs dialing and pre-`connect(2)` IP validation, `github.com/miekg/dns` + `net.DefaultResolver` for DNS, and `golang.org/x/sys/unix` for peer credentials), ambiguous "not found" resolver errors return empty `NOERROR` (`NODATA`) so TXT/SRV-only domains never have negative caches poisoned. Because `quicksand-net` runs unprivileged in userspace, ICMP is handled locally within the guest stack (`10.0.2.0/24`) and external ICMP echo (`ping`) is not proxied. Even under `NetworkPolicy.FULL`, host loopback/unspecified destinations (`127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::`, and their mapped/NAT64 forms) and any unregistered destination in the virtual guest subnet `10.0.2.0/24` (including virtual gateway `10.0.2.2`) always fail closed rather than reaching host loopback listeners or leaking to the host network — use `Forward(Guest(...), Host(...))` (or an explicit loopback CIDR rule) to expose host services to the guest. Custom policies (up to 4 MiB serialized JSON at both startup and live update) can be hot-updated atomically at runtime via `sb.network.update(...)` and `sb.network.{egress, ingress, forwards}` over the sidecar's private authenticated Protocol v2 control API (`PUT /state`, `POST/DELETE /forwards`, `GET /events?since=N`).

## Port forwarding and ingress

```python
Sandbox(
    image="ubuntu",
    network=NetworkPolicy([Ingress.allow("127.0.0.1/32", ports=80)], default_ingress=RuleAction.DENY),
    port_forwards=[Forward(Host(8080), Guest(80)), Forward(Host("0.0.0.0", 8443), Guest(443))],
)
```

Port wiring (`Forward`) and inbound firewall filtering (`Ingress`) are decoupled by single responsibility:

- Each `Forward(Host, Guest)` opens a TCP or UDP host listener managed by `quicksand-net` (including ephemeral `Host(0)`). Runtime forwards can be added, listed, closed, and removed via `sb.network.forwards.{add, list, remove, clear}` (supporting both `await` and `async with`).
- Each `Ingress` rule inside `NetworkPolicy` (evaluated top-to-bottom against `default_ingress`) filters accepted client connections by remote source CIDR, guest destination port, and protocol, and immediately revokes active connections when rules change via `sb.network.ingress.{allow, deny, remove, clear}` or `sb.network.update(...)`.

## Guest forwarding

```python
Sandbox(
    image="ubuntu",
    port_forwards=[Forward(Guest(3128), Host(8080))],
)
```

Each `Forward(Guest, Host)` becomes a guest-forward entry in `quicksand-net` (configurable at boot via `port_forwards` or dynamically via `sb.network.forwards.add(...)`). When the guest connects to `10.0.2.101:3128`, `quicksand-net` intercepts the TCP flow in netstack and opens a fresh host-side TCP connection to `127.0.0.1:8080` directly in Go — giving each guest connection its own independent host TCP stream with no per-connection helper subprocess.

Guest forwards work under `NetworkPolicy.MOUNTS_ONLY` and custom default-deny policies. The guest address is validated to sit inside `10.0.2.0/24` and away from reserved addresses (`10.0.2.2`, `10.0.2.3`, `10.0.2.15`) and the SMB tunnel (`10.0.2.100:445`).

## Per-sandbox concurrency limits

To keep a single sandbox from exhausting host sockets or file descriptors, `quicksand-net` applies bounded per-sandbox flow budgets across all networked policies (including `NetworkPolicy.FULL`):

| Scope | Default cap | Overflow behavior | `sb.network.events()` reason |
|---|---|---|---|
| Outbound TCP egress | 512 concurrent flows | TCP RST (`r.Complete(true)`) | `"egress TCP flow limit reached"` |
| Outbound UDP egress | 256 concurrent 5-tuples (30 s idle hold) | Packet dropped | `"egress UDP flow limit reached"` |
| `Forward(Guest, Host)` | 128 concurrent TCP flows | TCP RST | `"guest forward flow limit reached"` |
| Internal SMB mount (`10.0.2.100:445`) | 64 dedicated TCP flows | TCP RST | `"SMB forward flow limit reached"` |
| Built-in DNS (`10.0.2.3:53`) | 64 concurrent workers | UDP `SERVFAIL` / TCP close | — |
| Per ingress listener | 256 TCP conns / 256 UDP peer sessions | TCP close / UDP drop | `"ingress TCP connection limit reached"` / `"ingress UDP session limit reached"` |

Note that host-side `quicksand-net` state (active policy rules, ingress listeners, and open host sockets) lives outside the QEMU VM, so `checkpoint()` / `revert()` (`savevm` / `loadvm`) does not roll it back; callers should re-apply `sb.network.update(...)` after reverting if policy changed since the checkpoint.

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
