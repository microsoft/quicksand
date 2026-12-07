# Network and Isolation

*See [Under the Hood: Network and Isolation](../under-the-hood/07-network-and-isolation.md) for how policies run inside the bundled `quicksand-net` host-side userspace network stack.*

All examples below assume:
```python
from quicksand import (
    LAN,
    PUBLIC,
    Egress,
    Forward,
    Guest,
    Host,
    Ingress,
    NetworkPolicy,
    Sandbox,
)
```

## Default: isolated

By default, the sandbox boots with a virtual NIC attached and `NetworkPolicy.deny_all()`:

```python
async with Sandbox(image="ubuntu") as sb:  # network=NetworkPolicy.deny_all() by default
    result = await sb.execute("curl https://example.com")
    # Fails — no outbound egress allowed
```

The VM can still share files with the host (via CIFS mounts), use declared `port_forwards`, and update firewall rules at runtime via `sb.network`. Only outbound internet, LAN, and DNS connections are blocked.

> **`NetworkPolicy.deny_all()` vs `network=False`:** `NetworkPolicy.deny_all()` (the default) keeps the VM's virtual NIC attached and blocks all outbound egress in the host firewall — CIFS mounts, declared `port_forwards`, and live `sb.network` updates still work. `network=False` removes the virtual NIC hardware completely (air-gapped: no `eth0`, no `quicksand-net`, no CIFS mounts, no `port_forwards`, no runtime network changes; 9p mounts only). Bare `NetworkPolicy()` is not allowed; always pick a preset or pass explicit rules.

## Friendly presets

`NetworkPolicy` provides four presets covering the common outbound modes (all keep cloud metadata / IMDS `169.254.169.254`, link-local, and host loopback blocked):

```python
# Public internet only (blocks RFC 1918 / IPv6 ULA LAN, IMDS, and host loopback):
async with Sandbox(image="ubuntu", network=NetworkPolicy.public()) as sb:
    await sb.execute("apt update && apt install -y python3")
    await sb.execute("pip install requests")
    await sb.execute("curl https://api.example.com")

# Private RFC 1918 / IPv6 ULA LAN only (blocks public internet, IMDS, loopback):
async with Sandbox(image="ubuntu", network=NetworkPolicy.lan()) as sb:
    ...

# Both public internet and RFC 1918 / IPv6 ULA LAN (still blocks IMDS and loopback):
async with Sandbox(image="ubuntu", network=NetworkPolicy.allow_all()) as sb:
    ...
```

> **Reaching host services & protocols:** `quicksand-net` forwards TCP and UDP egress (including DNS) via the host without elevated privileges; external ICMP echo (`ping` to external hosts) is not proxied. Guest DNS returns synthetic `198.18.0.0/15` `A` records and empty `AAAA` answers while the host transparently dials real IPv4/IPv6 upstreams (enabling live domain-level policy switches). Unlike QEMU SLIRP, `10.0.2.2` is only the virtual gateway and does **not** alias host `127.0.0.1` — host loopback/unspecified targets (`127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::`, including via DNS such as `localhost` or NAT64), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `168.63.129.16`), and unregistered destinations inside `10.0.2.0/24` always fail closed even under `NetworkPolicy.allow_all()` (`Egress.allow(PUBLIC, LAN)`) unless matched by an explicit CIDR rule or `Egress.allow(..., cidrs=...)`. Use `Forward(Guest(...), Host(...))` to expose host services to the guest.

## Network configurations

`network` separates VM NIC hardware (`network=False`) from ordered firewall policy (`NetworkPolicy`):

| Configuration | CLI (`quicksand run ...`) | Internet | LAN (RFC 1918 / ULA) | CIFS mounts & forwards | 9p mounts |
|---------------|---------------------------|----------|----------------------|------------------------|-----------|
| `NetworkPolicy.deny_all()` *(default)* | *(default)* / `--egress deny_all` | No | No | Yes | Yes |
| `NetworkPolicy.public()` | `--egress public` | Yes | No | Yes | Yes |
| `NetworkPolicy.lan()` | `--egress lan` | No | Yes | Yes | Yes |
| `NetworkPolicy.allow_all()` | `--egress allow_all` | Yes | Yes | Yes | Yes |
| `NetworkPolicy(Egress.allow("pypi.org"))` | `--egress pypi.org` | Allowlisted only | No | Yes | Yes |
| `network=False` | `--no-network` | No (no guest NIC) | No | No | Yes |

In the CLI, `quicksand run` mirrors the same split: omitted flags and `--egress deny_all` use `NetworkPolicy.deny_all()`, `--no-network` sets `network=False`, repeatable `--egress TARGET` accepts `deny_all`, `public`, `lan`, `allow_all`, domain patterns, or IP/CIDRs, and repeatable `--ingress CIDR` restricts `-p` callers to that CIDR allowlist (`Ingress.allow(*cidrs)` + `Ingress.deny()`).

## Port forwarding

`port_forwards` is a list of `Forward(src, dst)` objects (and `sb.port_forwards` manages them at runtime). Each one connects a `Host` endpoint to a `Guest` endpoint, and the order decides the direction. An endpoint is a port with an optional address, written whichever way reads best:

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
    network=NetworkPolicy.public(),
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

Expose a service running on the host to code inside the VM. This works even in the default `NetworkPolicy.deny_all()`, where every other outbound connection is blocked, so it is the way to offer a sandbox a carefully chosen slice of the outside world such as an HTTP proxy or one of your own APIs:

```python
async with Sandbox(
    image="ubuntu",  # NetworkPolicy.deny_all() by default: no internet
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

Each guest connection becomes its own connection on the host, so concurrent requests and keep-alive sessions behave normally. When the guest is the source its address must be inside `10.0.2.0/24` and may not be the gateway (`10.0.2.2`), the DNS forwarder (`10.0.2.3`), the guest itself (`10.0.2.15`), or the mount tunnel (`10.0.2.100:445`). All port forwards require a guest network device and are rejected when `network=False`.

## Custom network policies (host-enforced egress and ingress)

Pass a `NetworkPolicy` containing ordered `Egress` and `Ingress` firewall rules to enforce fine-grained outbound and inbound filtering outside the VM using the bundled `quicksand-net` userspace network stack (included by default in `quick-sandbox`). Port wiring itself is always configured separately with `Forward` (at boot via `port_forwards=[...]` or at runtime via `sb.port_forwards`). Prebuilt `quicksand-net` wheels are published for Linux (`x86_64`, `aarch64` — `manylinux_2_17` + `musllinux_1_1`), macOS (`arm64` and `x86_64` `universal2`, macOS 13.0+), and Windows (`AMD64`, `ARM64`). Releases publish wheels only; on supported x86_64/ARM64 Linux, macOS 13.0+, or Windows environments without a matching prebuilt wheel, you can build from a source checkout with Go 1.27.3 installed (or Go 1.21+ with network access so `GOTOOLCHAIN=auto` downloads Go 1.27.3 automatically; source builds carry the same macOS 13.0+ minimum): `pip install 'git+https://github.com/microsoft/quicksand.git#subdirectory=packages/quicksand-net'`. Network packet routing, DNS resolution, IP/port/protocol enforcement, and ingress filtering all run in the host sidecar outside the guest kernel, so code inside the VM (including root) cannot tamper with the policy engine or bypass L3/L4 rules, and no proxy environment variables or host root privileges are required.

```python
from quicksand import Egress, Forward, Guest, Host, Ingress, NetworkPolicy, Sandbox

policy = NetworkPolicy(
    Egress.allow("pypi.org", "*.pythonhosted.org", ports=443),
    Egress.allow("api.github.com", ports=443),
    # Pin an internal hostname to its expected private CIDR (or LAN) without opening raw LAN IPs:
    Egress.allow("artifact.corp.internal", cidrs="10.20.0.0/16", ports=443),
    # Restrict inbound callers on forwarded guest port 8000 to host loopback only:
    Ingress.allow("127.0.0.1/32", ports=8000),
    Ingress.deny(ports=8000),
)

async with Sandbox(
    image="alpine",
    network=policy,
    port_forwards=[Forward(Host(0), Guest(8000), id="web")],  # Host(0) = ephemeral port
) as sb:
    # Allowed domains on port 443 succeed; other domains, raw IPs, and
    # unpermitted private/IMDS addresses (169.254.169.254, RFC1918, loopback) are blocked.
    bindings = await sb.port_forwards.list()
    web = next(b for b in bindings if b.id == "web")
    print(f"Guest port 8000 exposed on 127.0.0.1:{web.host_port}")

    # Add a persistent egress rule (prepended at highest precedence) or scope it
    # temporarily with `async with` (automatically removed on block exit):
    async with sb.network.egress.allow("example.com", ports=[80, 443]):
        await sb.execute("curl -sS https://example.com >/dev/null")

    # Dynamically expose another guest port for the duration of a block:
    async with sb.port_forwards.add(Forward(Host(0), Guest(9000))) as binding:
        print(f"Temporary forward on 127.0.0.1:{binding.host_port}")

    # Replace the entire policy atomically; existing flows violating the new
    # policy are revoked immediately.
    await sb.network.update(NetworkPolicy(Egress.allow("example.com", ports=[80, 443])))
    events = await sb.network.events()
```

You can pass rules variadically (`NetworkPolicy(rule1, rule2)`) or as an iterable (`NetworkPolicy([rule1, rule2])`), and inspect a policy with standard container operations (`len(policy)`, `iter(policy)`, `policy[0]`, `rule in policy`, `policy.egress`, `policy.ingress`). Boot arguments map 1:1 to runtime controllers: `mounts=` ↔ `sb.mounts` (`list`, `mount`, `unmount`), `port_forwards=` ↔ `sb.port_forwards` (`list`, `add`, `remove`, `clear`), and `network=` ↔ `sb.network` (`policy`, `refresh`, `update`, `events`, plus `sb.network.egress` and `sb.network.ingress`, each with `list`, `allow`, `deny`, `remove`, `clear`; `sb.network.policy` returns `None` when `network=False`). Runtime mutators (`sb.mounts.mount(...)`, `sb.port_forwards.add(...)`, `sb.network.egress.{allow,deny}(...)`, `sb.network.ingress.{allow,deny}(...)`) support both persistent (`await`) and scoped (`async with`) usage.

What is enforced by default:
- **Default-deny L3/L4 egress**: rules evaluate top-to-bottom (first match wins) across four orthogonal axes: `domains`, `cidrs` (which accepts literal IPs/CIDRs and the built-in `PUBLIC` / `LAN` IP-range targets), `ports`, and `protocol`. Values within a single field are ORed; different fields on the same rule are ANDed; multiple rules are ORed. `Egress.allow(...)` / `Egress.deny(...)` auto-classify homogeneous positional arguments into either `domains` or `cidrs` (mixing domains with CIDRs/targets positionally raises `ValueError`; literal strings `"public"` / `"lan"` passed positionally remain hostnames, not `PUBLIC`/`LAN`). Direct real-IP connections cannot match rules that specify `domains`. DNS lookups use Go's standard `net.DefaultResolver` on the host (OS resolver on macOS/Windows; pure-Go `/etc/hosts` + `/etc/resolv.conf` on Linux because wheels are built with `CGO_ENABLED=0`).
- **Fake-IP DNS binding & DNS filtering**: only domains permitted by a matching domain or target (`PUBLIC`/`LAN`) allow rule resolve, returning synthetic `198.18.0.0/15` addresses; disallowed queries — including on CIDR-only allowlists, by design to prevent DNS exfiltration — return `REFUSED`. To allow public hostnames on specific ports while keeping private/IMDS networks blocked, use `Egress.allow(PUBLIC, ports=[...])` (or `Egress.allow("*", ports=[...])` for domain-only with SNI inspection). Unallocated synthetic addresses in `198.18.0.0/15` are rejected fail-closed; connections to an allocated synthetic IP are looked up in the per-sandbox pool by destination address (the sidecar does not attribute DNS queries to individual guest processes) and re-evaluated against the live policy for that mapped domain, port, protocol, and (with `inspect_sni=True`) TLS SNI / HTTP `Host`.
- **TLS SNI and HTTP `Host` inspection (`inspect_sni=True`)**: on connections to port 443 that rely on domain authorization, the sidecar parses the TLS `ClientHello` SNI using Go's standard `crypto/tls` handshake parser (failing closed if missing, unparsable, mismatched against the resolved domain, or carrying TLS Encrypted ClientHello / ECH extension `0xfe0d` — including ECH GREASE sent by modern browsers/clients such as Chrome/BoringSSL, since `quicksand-net` cannot distinguish real ECH from ECH GREASE without terminating TLS) and blocks UDP/QUIC on ports 80 and 443 for flows requiring domain inspection. Flows permitted by an applicable CIDR or target (`PUBLIC`/`LAN`) allow rule (when not preceded by a domain rule) bypass L7 domain inspection — add an explicit UDP deny rule if you also want to block UDP to CIDR-allowed destinations. Disabling `inspect_sni=False` allows ECH / ECH GREASE and QUIC clients, but reduces enforcement from L7 SNI/`Host` verification to Fake-IP DNS-to-connection binding (a guest can send a mismatched SNI or HTTP `Host` header over an allowed Fake-IP). On port 80, `inspect_sni=True` uses Go's standard `net/http` (`http.Server` + `httputil.ReverseProxy`) to verify HTTP/1.1 `Host` headers on every request (including keep-alive requests) and fails closed on `CONNECT`, `Upgrade`, or malformed requests. Because `quicksand-net` does not perform TLS MITM, it cannot inspect HTTP `Host`/`:authority` headers inside an encrypted TLS stream — do not treat domain allowlists as a defense against classic inside-TLS CDN domain fronting across hosts sharing an allowed TLS certificate/SNI.
- **Always-on SSRF & DNS-rebinding defense + domain `cidrs=` pinning**: domain allow rules with no explicit `cidrs=` default to `PUBLIC` — rejecting resolved private/reserved, link-local/IMDS (`169.254.169.254`, `168.63.129.16`), and host loopback IPs after host DNS resolution and dialing the validated IP directly. To permit an internal hostname resolving to private/LAN/loopback space without opening raw IP egress, constrain its resolved IP range with `cidrs=`: e.g. `Egress.allow("db.internal", cidrs="10.0.0.0/8", ports=5432)` or `Egress.allow("git.corp.local", cidrs=LAN, ports=443)`. For DNS64/NAT64 networks, embedded private IPv4 destinations are blocked under the well-known prefix (`64:ff9b::/96`), automatically discovered RFC 7050 (`ipv4only.arpa.`) prefixes, and any explicitly configured `nat64_prefixes=[...]` (RFC 6052 `/32`, `/40`, `/48`, `/56`, `/64`, `/96`); hosts on restricted DNS64 networks without `ipv4only.arpa.` or a known translation prefix can also enforce IPv4-only upstream dialing with a leading `Egress.deny("::/0")`.
- **Live atomic policy updates & active-flow revocation**: `sb.network.update(...)` and `sb.network.{egress, ingress}.*` atomically commit the full policy snapshot over `PUT /state` and immediately revoke active egress and ingress connections that violate the updated policy. `sb.config` remains immutable; `sb.save()` captures the live policy and active forwards atomically from the sidecar.
- **Checkpoints (`checkpoint()` / `revert()`) do not roll back host network state**: `revert()` only issues QEMU `loadvm` for guest RAM, disk, and device state — it does **not** restore host-side `quicksand-net` policy rules, runtime forwards (`sb.port_forwards`), or host TCP/UDP connections. In particular, if you relax policy after creating a checkpoint, reverting the VM leaves the relaxed policy active; re-apply the intended policy with `await sb.network.update(...)` and re-establish network connections after reverting.
- **Per-sandbox concurrency limits**: To prevent a guest from exhausting host sockets/file descriptors, `quicksand-net` enforces per-sandbox flow caps across all networked sandboxes (including `Egress.allow(PUBLIC, LAN)`): 512 concurrent TCP egress flows (excess connections receive TCP RST; `sb.network.events()` reason `"TCP egress flow limit reached"`), 256 concurrent UDP egress 5-tuples held for a 30 s idle timeout (excess packets dropped; `"UDP egress flow limit reached"`), 128 concurrent `Forward(Guest, Host)` flows (`"guest forward flow limit reached"`), 64 dedicated internal SMB mount flows (`"SMB forward flow limit reached"`), 64 concurrent built-in DNS workers on `10.0.2.3:53` (queries over UDP or accepted TCP receive `SERVFAIL` when all 64 worker slots are busy, and the TCP DNS listener applies `Accept()` backpressure at 64 concurrent TCP connections), and 256 concurrent TCP connections / 256 UDP peer sessions per host-to-guest forward listener (`"ingress TCP connection limit reached"` / `"ingress UDP session limit reached"`).
- **Source-filtered ingress firewall & dynamic forwards**: declared host-to-guest `Forward` listeners allow inbound callers unless denied by an `Ingress` rule. `Ingress.allow(...)` / `Ingress.deny(...)` rules evaluate top-to-bottom (first match wins); append a catch-all `Ingress.deny(ports=...)` (or `Ingress.deny()`) after specific `Ingress.allow(...)` rules to enforce default-deny ingress. Binding a non-loopback `Forward(Host("0.0.0.0", ...), Guest(...))` without `Ingress` rules logs a warning. IPv4 binds (`0.0.0.0`, `127.0.0.1`) use `tcp4`/`udp4` and IPv6 binds (`::`, `::1`) use `tcp6`/`udp6` (`IPV6_V6ONLY`), so `0.0.0.0` and `::` can coexist on the same port when dual-family listening is needed.
- **Mounts & guest forwards preserved**: CIFS mounts (relayed by `quicksand-net` to a dedicated per-sandbox `quicksand-smb` subprocess over a private Unix domain socket on macOS/Linux with zero host TCP ports, or an in-process loopback TCP listener on Windows) and `Forward(Guest, Host)` tunnels continue to work seamlessly under any `NetworkPolicy` (including the default `NetworkPolicy.deny_all()`). On Windows, where `quicksand-smb` runs in-process inside the host Python process (bounded by per-server connection, frame-size, and open-FD caps), opt into native Windows SMB (`QUICKSAND_WINDOWS_NATIVE_SMB=1`) if strict out-of-process filesystem serving is required.

## Security boundary

The VM provides strong isolation:

- **Separate kernel.** The guest runs its own Linux kernel. A crash or exploit inside the VM doesn't affect the host.
- **No shared filesystem** by default. The guest can only see files you explicitly mount.
- **No internet** by default. The guest can't reach external hosts unless you opt in with `Egress.allow(...)`.
- **No root privileges on host.** The entire VM runs as a normal user process. No Docker daemon, no admin privileges.

The agent can execute arbitrary code inside the VM, including installing packages, modifying system files, and running as root, all without any risk to the host. The point is to give the agent a computer it can't break out of.

## Common patterns

**Install dependencies then go offline:**
```python
# Phase 1: online
async with Sandbox(
    image="ubuntu",
    network=NetworkPolicy.public(),
    save="with-deps",
) as sb:
    await sb.execute("apt update && apt install -y python3 python3-pip")
    await sb.execute("pip install -r requirements.txt")

# Phase 2: offline (more secure — default NetworkPolicy.deny_all())
async with Sandbox(image="with-deps") as sb:
    async with sb.mounts.mount("/host/code", "/mnt/code"):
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
    network=NetworkPolicy.public(),
    port_forwards=[Forward(Host(3000), Guest(3000))],
) as sb:
    await sb.execute("cd /app && node server.js &")
    # Test from host: requests.get("http://localhost:3000")
```
