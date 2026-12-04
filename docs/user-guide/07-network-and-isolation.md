# Network and Isolation

*See [Under the Hood: Network and Isolation](../under-the-hood/07-network-and-isolation.md) for how these modes translate to QEMU's SLIRP networking and `restrict=on`.*

All examples below assume:
```python
from quicksand import Sandbox, NetworkMode, Forward, Host, Guest
```

## Default: isolated

By default, the sandbox has no internet access:

```python
async with Sandbox(image="ubuntu") as sb:  # network_mode=MOUNTS_ONLY by default
    result = await sb.execute("curl https://example.com")
    # Fails — no internet access
```

The VM can still share files with the host (via mounts) and communicate with the guest agent. Only outbound internet connections are blocked.

## Enabling internet

```python
async with Sandbox(image="ubuntu", network_mode=NetworkMode.FULL) as sb:
    await sb.execute("apt update && apt install -y python3")
    await sb.execute("pip install requests")
    await sb.execute("curl https://api.example.com")
```

## Network modes

| Mode | Internet | File mounts (CIFS) | File mounts (9p) |
|------|----------|-------------------|------------------|
| `MOUNTS_ONLY` (default) | No | Yes | Yes |
| `FULL` | Yes | Yes | Yes |
| `NONE` | No | No | Yes (9p only) |

## Port forwarding

`port_forwards` is a list of `Forward(src, dst)` objects. Each one connects a `Host` endpoint to a `Guest` endpoint, and the order decides the direction. An endpoint is a port with an optional address, written whichever way reads best:

```python
Host(8080)                    # port only, address defaults to 127.0.0.1
Host("0.0.0.0", 8080)         # address and port
Host("0.0.0.0:8080")          # the same, as one string
Host(port=8080, address="0.0.0.0")
```

`Guest` takes the same forms. Its address is optional too and defaults to the right value for its side of the forward.

> `PortForward(host=..., guest=...)` is a deprecated alias for `Forward(Host(...), Guest(...))`. It still works but emits a `DeprecationWarning`.

### Host to guest: reach the guest from the host

Expose a service running inside the VM on a host port:

```python
async with Sandbox(
    image="ubuntu",
    network_mode=NetworkMode.FULL,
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

By default the host side binds `127.0.0.1`, so the port is reachable only from the host itself. Set `Host("0.0.0.0", 8080)` to make it reachable from other machines on your network. The guest address almost never needs setting, since the VM has a single IP that QEMU fills in.

### Guest to host: reach the host from the guest

Expose a service running on the host to code inside the VM. This works even in the default `MOUNTS_ONLY` mode, where every other outbound connection is blocked, so it is the way to offer a sandbox a carefully chosen slice of the outside world such as an HTTP proxy or one of your own APIs:

```python
async with Sandbox(
    image="ubuntu",  # MOUNTS_ONLY by default: no internet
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

Each guest connection becomes its own connection on the host, so concurrent requests and keep-alive sessions behave normally. When the guest is the source its address must be inside `10.0.2.0/24` and may not be the gateway (`10.0.2.2`), the DNS forwarder (`10.0.2.3`), the guest itself (`10.0.2.15`), or the mount tunnel (`10.0.2.100:445`). Guest-to-host forwards need a network device, so they are rejected with `NetworkMode.NONE`.

## Network policy (host-enforced egress and ingress)

Pass a `NetworkPolicy` to enforce fine-grained egress and ingress rules outside the VM using the bundled `quicksand-net` userspace network stack (`pip install 'quick-sandbox[net]'`). Prebuilt `quicksand-net` wheels are published for Linux (`x86_64`, `aarch64`), macOS Apple Silicon (`arm64`), and Windows (`AMD64`, `ARM64`). Releases publish wheels only; hosts without a prebuilt wheel (such as Intel macOS `x86_64`) can build from a source checkout with Go 1.27.3 installed (or Go 1.21+ with network access so `GOTOOLCHAIN=auto` downloads Go 1.27.3 automatically): `pip install 'git+https://github.com/microsoft/quicksand.git#subdirectory=packages/quicksand-net'`. Network packet routing, DNS resolution, IP/port/protocol enforcement, and ingress filtering all run in the host sidecar outside the guest kernel, so code inside the VM (including root) cannot tamper with the policy engine or bypass L3/L4 rules, and no proxy environment variables or host root privileges are required.

```python
from quicksand import EgressRule, IngressRule, NetworkPolicy, Sandbox

policy = NetworkPolicy(
    egress=[
        EgressRule(domains=["pypi.org", "*.pythonhosted.org"], ports=[443]),
        EgressRule(domains=["api.github.com"], ports=[443]),
    ],
    ingress=[
        IngressRule(
            id="web",
            guest_port=8000,
            host_port=0,  # OS-assigned ephemeral host port
            allow_from=["127.0.0.1/32"],
        ),
    ],
)

async with Sandbox(image="alpine", network_policy=policy) as sb:
    # Allowed domain on port 443 succeeds; other domains, raw IPs, and
    # private/IMDS addresses (169.254.169.254, RFC1918, loopback) are blocked.
    bindings = await sb.list_ingress()
    web = next(b for b in bindings if b.id == "web")
    print(f"Guest port 8000 exposed on 127.0.0.1:{web.host_port}")

    # Rules and ingress bindings can be updated live while the VM runs;
    # existing connections that violate the new policy are terminated.
    await sb.update_network_policy(
        NetworkPolicy(egress=[EgressRule(domains=["example.com"], ports=[80, 443])])
    )
    events = await sb.get_network_events()
```

What is enforced by default:
- **Default-deny L3/L4 egress** (`default_egress=RuleAction.DENY`): rules evaluate top-to-bottom (first match wins) across domains (`example.com`, `*.example.com`, `*`), CIDRs, ports, and TCP/UDP protocols. Direct real-IP connections cannot match domain-only allow rules. When `network_policy` is set, it governs all egress regardless of `network_mode` (`MOUNTS_ONLY` vs `FULL`, though `NetworkMode.NONE` is rejected) and supersedes `host_dns_proxy`. Host DNS resolution uses the OS resolver on macOS and Windows; on Linux, because `quicksand-net` wheels are compiled with `CGO_ENABLED=0`, Go's pure-Go resolver reads `/etc/hosts` and `/etc/resolv.conf` directly rather than dynamically loaded libc NSS modules (such as Avahi/mDNS).
- **Fake-IP DNS binding & DNS filtering**: only domains permitted by a matching domain rule (or `default_egress=RuleAction.ALLOW`) resolve, returning synthetic `198.18.0.0/15` addresses; disallowed queries — including on CIDR-only allowlists, by design to prevent DNS exfiltration — return `REFUSED`. To allow public hostnames on specific ports while keeping private/IMDS networks blocked, use `EgressRule(domains=["*"], ports=[...])` with `block_private=True`. Unallocated synthetic addresses in `198.18.0.0/15` are rejected fail-closed; connections to an allocated synthetic IP are looked up in the per-sandbox pool by destination address (the sidecar does not attribute DNS queries to individual guest processes) and re-evaluated against the live policy for that mapped domain, port, protocol, and (with `inspect_sni=True`) TLS SNI / HTTP `Host`.
- **TLS SNI and HTTP `Host` inspection (`inspect_sni=True`)**: on domain-matched connections to port 443, the sidecar parses the TLS `ClientHello` SNI (failing closed if missing, unparsable, mismatched against the resolved domain, or carrying TLS Encrypted ClientHello / ECH extension `0xfe0d` — including ECH GREASE sent by modern browsers/clients such as Chrome/BoringSSL, since `quicksand-net` cannot distinguish real ECH from ECH GREASE without terminating TLS) and blocks UDP/443 (QUIC) for domain rules. Disabling `inspect_sni=False` allows ECH / ECH GREASE and QUIC clients, but reduces enforcement from L7 SNI/`Host` verification to Fake-IP DNS-to-connection binding (a guest can send a mismatched SNI or HTTP `Host` header over an allowed Fake-IP). On port 80, `inspect_sni=True` verifies HTTP/1.x `Host` headers on every request (including keep-alive requests) and fails closed on `CONNECT`, `Upgrade`, or malformed/ambiguously framed requests. Because `quicksand-net` does not perform TLS MITM, it cannot inspect HTTP `Host`/`:authority` headers inside an encrypted TLS stream — do not treat domain allowlists as a defense against classic inside-TLS CDN domain fronting across hosts sharing an allowed TLS certificate/SNI.
- **SSRF & DNS-rebinding defense (`block_private=True`)**: blocks loopback, RFC1918, link-local / cloud IMDS (`169.254.169.254`), CGNAT, and IPv6 ULA/link-local targets after host DNS resolution and dials the validated IP directly.
- **Live policy updates & active-flow revocation**: `update_network_policy()` atomically replaces egress rules, terminates active egress flows that are no longer permitted, and reconciles `policy.ingress` bindings (removing stale policy-managed rules and adding new ones while preserving `Forward(Host, Guest)` bindings).
- **Source-filtered dynamic ingress**: `IngressRule(allow_from=[...])` restricts which client CIDRs may reach forwarded guest ports, with runtime `add_ingress()`, `remove_ingress()`, and `list_ingress()`.
- **Mounts & guest forwards preserved**: CIFS mounts (relayed over a private Unix domain socket on macOS/Linux with zero host TCP ports, or loopback TCP on Windows) and `Forward(Guest, Host)` tunnels continue to work seamlessly under a default-deny `NetworkPolicy`.

## Security boundary

The VM provides strong isolation:

- **Separate kernel.** The guest runs its own Linux kernel. A crash or exploit inside the VM doesn't affect the host.
- **No shared filesystem** by default. The guest can only see files you explicitly mount.
- **No network** by default. The guest can't reach the internet or the host network unless you opt in.
- **No root on host.** The entire VM runs as a normal user process. No Docker daemon, no admin privileges.

The agent can execute arbitrary code inside the VM, including installing packages, modifying system files, and running as root, all without any risk to the host. The point is to give the agent a computer it can't break out of.

## Common patterns

**Install dependencies then go offline:**
```python
# Phase 1: online
async with Sandbox(image="ubuntu", network_mode=NetworkMode.FULL, save="with-deps") as sb:
    await sb.execute("apt update && apt install -y python3 python3-pip")
    await sb.execute("pip install -r requirements.txt")

# Phase 2: offline (more secure — MOUNTS_ONLY by default)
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
    network_mode=NetworkMode.FULL,
    port_forwards=[Forward(Host(3000), Guest(3000))],
) as sb:
    await sb.execute("cd /app && node server.js &")
    # Test from host: requests.get("http://localhost:3000")
```
