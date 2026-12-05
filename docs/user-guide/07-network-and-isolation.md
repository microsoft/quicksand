# Network and Isolation

*See [Under the Hood: Network and Isolation](../under-the-hood/07-network-and-isolation.md) for how policies run inside the bundled `quicksand-net` host-side userspace network stack.*

All examples below assume:
```python
from quicksand import (
    Egress,
    Forward,
    Guest,
    Host,
    Ingress,
    NetworkPolicy,
    RuleAction,
    Sandbox,
)
```

## Default: isolated

By default, the sandbox has no internet access (`NetworkPolicy.MOUNTS_ONLY`):

```python
async with Sandbox(image="ubuntu") as sb:  # network=NetworkPolicy.MOUNTS_ONLY by default
    result = await sb.execute("curl https://example.com")
    # Fails — no internet access
```

The VM can still share files with the host (via mounts) and communicate with the guest agent. Only outbound internet connections are blocked.

## Enabling internet

```python
async with Sandbox(image="ubuntu", network=NetworkPolicy.FULL) as sb:
    await sb.execute("apt update && apt install -y python3")
    await sb.execute("pip install requests")
    await sb.execute("curl https://api.example.com")
```

> **Reaching host services & protocols:** `quicksand-net` forwards TCP and UDP egress (including DNS) via the host without elevated privileges; external ICMP echo (`ping` to external hosts) is not proxied. Even under `NetworkPolicy.FULL`, guest DNS returns synthetic `198.18.0.0/15` `A` records and empty `AAAA` answers while the host transparently dials real IPv4/IPv6 upstreams (enabling live domain-level policy switches). Unlike QEMU SLIRP, `10.0.2.2` is only the virtual gateway and does **not** alias host `127.0.0.1` — host loopback/unspecified targets (`127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::`, including via DNS such as `localhost` or NAT64) and unregistered destinations inside `10.0.2.0/24` always fail closed even under `NetworkPolicy.FULL` (unless matched by an explicit loopback CIDR allow rule). Use `Forward(Guest(...), Host(...))` to expose host services to the guest.

## Network policy presets

`NetworkPolicy` is an ordered container of `Egress | Ingress` firewall rules, with three built-in presets:

| Preset | Internet | File mounts (CIFS) | File mounts (9p) |
|--------|----------|-------------------|------------------|
| `NetworkPolicy.MOUNTS_ONLY` (default) | No (default-deny egress) | Yes | Yes |
| `NetworkPolicy.FULL` | Yes (unrestricted egress) | Yes | Yes |
| `NetworkPolicy.NONE` | No (no guest NIC) | No | Yes (9p only) |

## Port forwarding

`port_forwards` is a list of `Forward(src, dst)` objects. Each one connects a `Host` endpoint to a `Guest` endpoint, and the order decides the direction. An endpoint is a port with an optional address, written whichever way reads best:

```python
Host(8080)                    # port only, address defaults to 127.0.0.1
Host("0.0.0.0", 8080)         # address and port
Host("0.0.0.0:8080")          # the same, as one string
Host(port=8080, address="0.0.0.0")
```

`Guest` takes the same forms. Its address is optional too and defaults to the right value for its side of the forward.

### Host to guest: reach the guest from the host

Expose a service running inside the VM on a host port:

```python
async with Sandbox(
    image="ubuntu",
    network=NetworkPolicy.FULL,
    port_forwards=[Forward(Host(8080), Guest(80))],
) as sb:
    await sb.execute("apt install -y nginx && nginx")
    # Now accessible at http://localhost:8080 on the host
```

Multiple forwards are supported:

```python
port_forwards=[
    Forward(Host(8080), Guest(80)),      # HTTP
    Forward(Host(8443), Guest(443)),     # HTTPS
    Forward(Host(5432), Guest(5432)),    # PostgreSQL
]
```

By default the host side binds `127.0.0.1`, so the port is reachable only from the host itself. Set `Host("0.0.0.0", 8080)` to make it reachable from other machines on your network. The guest address almost never needs setting, since the VM has a single IP that `quicksand-net` fills in.

### Guest to host: reach the host from the guest

Expose a service running on the host to code inside the VM. This works even in the default `NetworkPolicy.MOUNTS_ONLY` preset, where every other outbound connection is blocked, so it is the way to offer a sandbox a carefully chosen slice of the outside world such as an HTTP proxy or one of your own APIs:

```python
async with Sandbox(
    image="ubuntu",  # NetworkPolicy.MOUNTS_ONLY by default: no internet
    port_forwards=[Forward(Guest(3128), Host(8080))],
) as sb:
    # Inside the VM, 10.0.2.101:3128 is the host's 127.0.0.1:8080
    await sb.execute("curl -x http://10.0.2.101:3128 https://example.com")
```

The guest dials `Guest.address:Guest.port`. The address defaults to `10.0.2.101`, a virtual address on the VM's private network. The host side defaults to `127.0.0.1` and may be any address or hostname the host can reach, which turns the forward into a pinhole from an offline sandbox to exactly one remote service:

```python
port_forwards=[
    Forward(Guest(3128), Host(8080)),                     # proxy on the host
    Forward(Guest(80), Host(5000)),                       # your API
    Forward(Guest("10.0.2.102", 80), Host(5001)),         # a second API on guest port 80
    Forward(Guest(5432), Host("db.internal", 5432)),      # relayed onward to one remote host
]
```

Each guest connection becomes its own connection on the host, so concurrent requests and keep-alive sessions behave normally. When the guest is the source its address must be inside `10.0.2.0/24` and may not be the gateway (`10.0.2.2`), the DNS forwarder (`10.0.2.3`), the guest itself (`10.0.2.15`), or the mount tunnel (`10.0.2.100:445`). Guest-to-host forwards need a network device, so they are rejected with `NetworkPolicy.NONE`.

## Custom network policies (host-enforced egress and ingress)

Pass a `NetworkPolicy` containing `Egress` and `Ingress` firewall rules to enforce fine-grained outbound and inbound filtering outside the VM using the bundled `quicksand-net` userspace network stack (included by default in `quick-sandbox`). Port wiring itself is always configured separately with `Forward` (either at boot via `port_forwards=[...]` or dynamically via `sb.network.forwards`). Prebuilt `quicksand-net` wheels are published for Linux (`x86_64`, `aarch64` — `manylinux_2_17` + `musllinux_1_1`), macOS (`arm64` and `x86_64` `universal2`, macOS 13.0+), and Windows (`AMD64`, `ARM64`). Releases publish wheels only; on supported x86_64/ARM64 Linux, macOS 13.0+, or Windows environments without a matching prebuilt wheel, you can build from a source checkout with Go 1.27.3 installed (or Go 1.21+ with network access so `GOTOOLCHAIN=auto` downloads Go 1.27.3 automatically; source builds carry the same macOS 13.0+ minimum): `pip install 'git+https://github.com/microsoft/quicksand.git#subdirectory=packages/quicksand-net'`. Network packet routing, DNS resolution, IP/port/protocol enforcement, and ingress filtering all run in the host sidecar outside the guest kernel, so code inside the VM (including root) cannot tamper with the policy engine or bypass L3/L4 rules, and no proxy environment variables or host root privileges are required.

```python
from quicksand import Egress, Forward, Guest, Host, Ingress, NetworkPolicy, RuleAction, Sandbox

policy = NetworkPolicy(
    [
        Egress.allow("pypi.org", "*.pythonhosted.org", ports=443),
        Egress.allow("api.github.com", ports=443),
        Ingress.allow("127.0.0.1/32", ports=8000),
    ],
    default_ingress=RuleAction.DENY,
)

async with Sandbox(
    image="alpine",
    network=policy,
    port_forwards=[Forward(Host(0), Guest(8000), id="web")],  # Host(0) = ephemeral port
) as sb:
    # Allowed domain on port 443 succeeds; other domains, raw IPs, and
    # private/IMDS addresses (169.254.169.254, RFC1918, loopback) are blocked.
    bindings = await sb.network.forwards.list()
    web = next(b for b in bindings if b.id == "web")
    print(f"Guest port 8000 exposed on 127.0.0.1:{web.host_port}")

    # Add a persistent egress rule (prepended at highest precedence) or scope it
    # temporarily with `async with` (automatically removed on block exit):
    async with sb.network.egress.allow("example.com", ports=[80, 443]):
        await sb.execute("curl -sS https://example.com >/dev/null")

    # Dynamically expose another guest port for the duration of a block:
    async with sb.network.forwards.add(Forward(Host(0), Guest(9000))) as binding:
        print(f"Temporary forward on 127.0.0.1:{binding.host_port}")

    # Replace the entire policy atomically; existing flows violating the new
    # policy are revoked immediately.
    await sb.network.update(NetworkPolicy([Egress.allow("example.com", ports=[80, 443])]))
    events = await sb.network.events()
```

You can also pass rules variadically (`NetworkPolicy(rule1, rule2)`) and inspect a policy with standard container operations (`len(policy)`, `iter(policy)`, `policy[0]`, `rule in policy`, `policy.egress`, `policy.ingress`). `sb.network` exposes three focused controllers — `sb.network.egress`, `sb.network.ingress`, and `sb.network.forwards` — each supporting `list()`, `remove(...)`, `clear()`, and both persistent (`await`) and scoped (`async with`) mutations.

What is enforced by default:
- **Default-deny L3/L4 egress** (`default_egress=RuleAction.DENY`): rules evaluate top-to-bottom (first match wins) across domains (`example.com`, `*.example.com`, `*`), CIDRs, ports, and TCP/UDP protocols. `Egress.allow(...)` / `Egress.deny(...)` auto-classify positional arguments into domains vs. IPs/CIDRs. Direct real-IP connections cannot match domain-only allow rules. DNS lookups use Go's standard `net.DefaultResolver` on the host (OS resolver on macOS/Windows; pure-Go `/etc/hosts` + `/etc/resolv.conf` on Linux because wheels are built with `CGO_ENABLED=0`).
- **Fake-IP DNS binding & DNS filtering**: only domains permitted by a matching domain rule (or `default_egress=RuleAction.ALLOW`) resolve, returning synthetic `198.18.0.0/15` addresses; disallowed queries — including on CIDR-only allowlists, by design to prevent DNS exfiltration — return `REFUSED`. To allow public hostnames on specific ports while keeping private/IMDS networks blocked, use `Egress.allow("*", ports=[...])` with `block_private=True`. Unallocated synthetic addresses in `198.18.0.0/15` are rejected fail-closed; connections to an allocated synthetic IP are looked up in the per-sandbox pool by destination address (the sidecar does not attribute DNS queries to individual guest processes) and re-evaluated against the live policy for that mapped domain, port, protocol, and (with `inspect_sni=True`) TLS SNI / HTTP `Host`.
- **TLS SNI and HTTP `Host` inspection (`inspect_sni=True`)**: on connections to port 443 that rely on domain authorization, the sidecar parses the TLS `ClientHello` SNI using Go's standard `crypto/tls` handshake parser (failing closed if missing, unparsable, mismatched against the resolved domain, or carrying TLS Encrypted ClientHello / ECH extension `0xfe0d` — including ECH GREASE sent by modern browsers/clients such as Chrome/BoringSSL, since `quicksand-net` cannot distinguish real ECH from ECH GREASE without terminating TLS) and blocks UDP/QUIC on ports 80 and 443 for flows requiring domain inspection. Flows permitted by an applicable CIDR allow rule (including mixed domain/CIDR allow rules) bypass L7 domain inspection — add an explicit UDP deny rule if you also want to block UDP to CIDR-allowed destinations. Disabling `inspect_sni=False` allows ECH / ECH GREASE and QUIC clients, but reduces enforcement from L7 SNI/`Host` verification to Fake-IP DNS-to-connection binding (a guest can send a mismatched SNI or HTTP `Host` header over an allowed Fake-IP). On port 80, `inspect_sni=True` uses Go's standard `net/http` `http.ReadRequest` / `http.Request.Write` to verify HTTP/1.1 `Host` headers on every request (including keep-alive requests) and fails closed on `CONNECT`, `Upgrade`, or malformed requests. Because `quicksand-net` does not perform TLS MITM, it cannot inspect HTTP `Host`/`:authority` headers inside an encrypted TLS stream — do not treat domain allowlists as a defense against classic inside-TLS CDN domain fronting across hosts sharing an allowed TLS certificate/SNI.
- **SSRF & DNS-rebinding defense (`block_private=True`)**: blocks loopback, RFC1918, link-local / cloud IMDS (`169.254.169.254`), CGNAT, and IPv6 ULA/link-local targets after host DNS resolution and dials the validated IP directly. For DNS64/NAT64 networks, embedded private IPv4 destinations are blocked under the well-known prefix (`64:ff9b::/96`), automatically discovered RFC 7050 (`ipv4only.arpa.`) prefixes, and any explicitly configured `nat64_prefixes=[...]` (RFC 6052 `/32`, `/40`, `/48`, `/56`, `/64`, `/96`); hosts on restricted DNS64 networks without `ipv4only.arpa.` or a known translation prefix can also enforce IPv4-only upstream dialing with a leading `Egress.deny("::/0")`.
- **Live atomic policy updates & active-flow revocation**: `sb.network.update(...)` and `sb.network.{egress, ingress}.*` atomically commit the full policy snapshot over `PUT /state` and immediately revoke active egress and ingress connections that violate the updated policy. `sb.config` remains immutable; `sb.save()` captures the live policy and active forwards atomically from the sidecar.
- **Checkpoints (`checkpoint()` / `revert()`) do not roll back host network state**: `revert()` only issues QEMU `loadvm` for guest RAM, disk, and device state — it does **not** restore host-side `quicksand-net` policy rules, runtime forwards (`sb.network.forwards`), or host TCP/UDP connections. In particular, if you relax policy after creating a checkpoint, reverting the VM leaves the relaxed policy active; re-apply the intended policy with `await sb.network.update(...)` and re-establish network connections after reverting.
- **Per-sandbox concurrency limits**: To prevent a guest from exhausting host sockets/file descriptors, `quicksand-net` enforces per-sandbox flow caps across all networked presets (including `NetworkPolicy.FULL`): 512 concurrent TCP egress flows (excess connections receive TCP RST; `sb.network.events()` reason `"egress TCP flow limit reached"`), 256 concurrent UDP egress 5-tuples held for a 30 s idle timeout (excess packets dropped; `"egress UDP flow limit reached"`), 128 concurrent `Forward(Guest, Host)` flows (`"guest forward flow limit reached"`), 64 dedicated internal SMB mount flows (`"SMB forward flow limit reached"`), 64 concurrent built-in DNS workers on `10.0.2.3:53` (excess UDP queries receive `SERVFAIL`, excess TCP connections close), and 256 concurrent TCP connections / 256 UDP peer sessions per host-to-guest forward listener (`"ingress TCP connection limit reached"` / `"ingress UDP session limit reached"`).
- **Source-filtered ingress firewall & dynamic forwards**: `Ingress.allow(...)` / `Ingress.deny(...)` rules filter which remote caller CIDRs may reach forwarded guest ports (evaluated top-to-bottom with `default_ingress=RuleAction.ALLOW` by default, or `default_ingress=RuleAction.DENY` for default-deny ingress). Leaving `default_ingress=RuleAction.ALLOW` with no `Ingress` rules is safe for loopback binds (`127.0.0.1` / `::1`), while binding a non-loopback `Forward(Host("0.0.0.0", ...), Guest(...))` without `Ingress` rules logs a warning. IPv4 binds (`0.0.0.0`, `127.0.0.1`) use `tcp4`/`udp4` and IPv6 binds (`::`, `::1`) use `tcp6`/`udp6` (`IPV6_V6ONLY`), so `0.0.0.0` and `::` can coexist on the same port when dual-family listening is needed.
- **Mounts & guest forwards preserved**: CIFS mounts (relayed by `quicksand-net` to a dedicated per-sandbox `quicksand-smb` subprocess over a private Unix domain socket on macOS/Linux with zero host TCP ports, or an in-process loopback TCP listener on Windows) and `Forward(Guest, Host)` tunnels continue to work seamlessly under any enabled `NetworkPolicy` (including `NetworkPolicy.MOUNTS_ONLY`). On Windows, where `quicksand-smb` runs in-process inside the host Python process (bounded by per-server connection, frame-size, and open-FD caps), opt into native Windows SMB (`QUICKSAND_WINDOWS_NATIVE_SMB=1`) if strict out-of-process filesystem serving is required.

## Security boundary

The VM provides strong isolation:

- **Separate kernel.** The guest runs its own Linux kernel. A crash or exploit inside the VM doesn't affect the host.
- **No shared filesystem** by default. The guest can only see files you explicitly mount.
- **No network** by default. The guest can't reach the internet or the host network unless you opt in.
- **No root privileges on host.** The entire VM runs as a normal user process. No Docker daemon, no admin privileges.

The agent can execute arbitrary code inside the VM, including installing packages, modifying system files, and running as root, all without any risk to the host. The point is to give the agent a computer it can't break out of.

## Common patterns

**Install dependencies then go offline:**
```python
# Phase 1: online
async with Sandbox(image="ubuntu", network=NetworkPolicy.FULL, save="with-deps") as sb:
    await sb.execute("apt update && apt install -y python3 python3-pip")
    await sb.execute("pip install -r requirements.txt")

# Phase 2: offline (more secure — NetworkPolicy.MOUNTS_ONLY by default)
async with Sandbox(image="with-deps") as sb:
    handle = await sb.mount("/host/code", "/mnt/code")
    await sb.execute("cd /mnt/code && python3 main.py")
```

**Allow internet access only through a proxy you control:**
```python
# Run an HTTP proxy on the host (127.0.0.1:8080) that enforces an allowlist,
# then hand the offline sandbox just that proxy.
async with Sandbox(
    image="ubuntu",
    port_forwards=[Forward(Guest(3128), Host(8080))],
) as sb:
    await sb.execute("export https_proxy=http://10.0.2.101:3128; pip install requests")
```

**Run a web server and test it:**
```python
async with Sandbox(
    image="ubuntu",
    network=NetworkPolicy.FULL,
    port_forwards=[Forward(Host(3000), Guest(3000))],
) as sb:
    await sb.execute("cd /app && node server.js &")
    # Test from host: requests.get("http://localhost:3000")
```
