# Network and Isolation

*See [Under the Hood: Network and Isolation](../under-the-hood/07-network-and-isolation.md) for how `quicksand-net` enforces policies, Fake-IP DNS, SNI/Host inspection, and NAT64/SSRF defenses.*

```python
from quicksand import (
    AlpineSandbox, Egress, Forward, Guest, Host, Ingress,
    LAN, NetworkPolicy, PUBLIC, Sandbox, UbuntuSandbox,
)
```

## Default: isolated

```python
async with UbuntuSandbox() as sb:  # NetworkPolicy.deny_all() by default
    result = await sb.execute("curl -fsS https://example.com")  # fails
```

> **`NetworkPolicy.deny_all()` vs `network=False`:** `deny_all()` keeps the virtual NIC (CIFS mounts, `port_forwards`, and live `sb.network` updates work), whereas `network=False` removes the NIC completely (9p mounts only); bare `NetworkPolicy()` is rejected.

Guest network settings do not control image downloads on the host. To require a local image, use [`pull=PullPolicy.Never`](docker-images.md#pull-policies) or `quicksand run --pull=never`.

## Presets and CLI

All presets block cloud metadata (IMDS) and host loopback; see [Under the Hood](../under-the-hood/07-network-and-isolation.md) for Fake-IP DNS, NAT64, and protocol details.

| Configuration | CLI (`quicksand run ...`) | Internet | LAN (RFC 1918 / ULA) | CIFS & forwards | 9p |
|---------------|---------------------------|----------|----------------------|-----------------|----|
| `NetworkPolicy.deny_all()` *(default)* | *(default)* / `--egress deny_all` | No | No | Yes | Yes |
| `NetworkPolicy.public()` | `--egress public` | Yes | No | Yes | Yes |
| `NetworkPolicy.lan()` | `--egress lan` | No | Yes | Yes | Yes |
| `NetworkPolicy.allow_all()` | `--egress allow_all` | Yes | Yes | Yes | Yes |
| `NetworkPolicy(Egress.allow("pypi.org"))` | `--egress pypi.org` | Allowlisted | No | Yes | Yes |
| `network=False` | `--no-network` | No (no NIC) | No | No | Yes |

```python
async with UbuntuSandbox(network=NetworkPolicy.public()) as sb:
    await sb.execute("apt-get update && apt-get install -y python3")
```

```bash
quicksand run --egress public ubuntu:24.04                   # public internet
quicksand run --egress pypi.org --egress 10.0.0.0/8 ubuntu:24.04
quicksand run -p 8080:80 --ingress 127.0.0.1/32 ubuntu:24.04 # restrict inbound callers
quicksand run --no-network ubuntu:24.04                      # air-gapped (no NIC)
```

## Port forwarding

`Forward(src, dst)` connects `Host` and `Guest` endpoints (order sets direction). `Host` defaults to `127.0.0.1` (`Host("0.0.0.0", 8080)` binds all interfaces; `Host(0)` picks an ephemeral port) and `Guest` defaults to `10.0.2.101` for guest-to-host forwards. Host-to-guest supports TCP and UDP; guest-to-host is TCP-only, works under `deny_all()`, and can target any host-reachable address (e.g., `Host("db.internal", 5432)`). See [Under the Hood](../under-the-hood/07-network-and-isolation.md) for reserved guest subnet addresses.

```python
# Host -> guest: reach a guest service at http://localhost:8080
async with UbuntuSandbox(network=NetworkPolicy.public(), port_forwards=[Forward(Host(8080), Guest(80))]) as sb:
    await sb.execute("apt-get update && apt-get install -y nginx && nginx")

# Guest -> host: expose a host proxy/API to an offline sandbox (guest dials 10.0.2.101:3128)
async with UbuntuSandbox(port_forwards=[Forward(Guest(3128), Host(3128))]) as sb:
    await sb.execute("curl -x http://10.0.2.101:3128 https://example.com")
```

## Custom policies and live updates

Custom `NetworkPolicy` rules run in the host-side `quicksand-net` sidecar outside the guest kernel — see [quicksand-net](../packages/quicksand-net.md) for wheels/builds and [Under the Hood](../under-the-hood/07-network-and-isolation.md) for enforcement internals.

```python
policy = NetworkPolicy(
    Egress.allow("pypi.org", "*.pythonhosted.org", ports=443),
    Egress.allow("artifact.corp.internal", cidrs="10.20.0.0/16", ports=443),
    Ingress.allow("127.0.0.1/32", ports=8000),
    Ingress.deny(ports=8000),
)

async with AlpineSandbox(network=policy, port_forwards=[Forward(Host(0), Guest(8000), id="web")]) as sb:
    web = next(b for b in await sb.port_forwards.list() if b.id == "web")
    print(f"Guest :8000 exposed on 127.0.0.1:{web.host_port}")

    # Temporarily allow example.com for this block (use `await` instead of `async with` to persist):
    async with sb.network.egress.allow("example.com", ports=[80, 443]):
        await sb.execute("curl -fsS https://example.com >/dev/null")

    # Dynamically expose a guest port for this block, then swap policy atomically:
    async with sb.port_forwards.add(Forward(Host(0), Guest(9000))) as binding:
        print(f"Temporary forward on 127.0.0.1:{binding.host_port}")
    await sb.network.update(NetworkPolicy(Egress.allow("example.com", ports=443)))
    events = await sb.network.events()
```

Boot arguments map 1:1 to runtime controllers (`NetworkPolicy` also supports `len()`, iteration, indexing, `.egress`, and `.ingress`). Runtime mutators (`mount`, `add`, `allow`, `deny`) support both persistent (`await`) and scoped (`async with`) usage:

| Boot argument | Runtime controller | Key methods |
|---------------|--------------------|-------------|
| `mounts=` | `sb.mounts` | `list()`, `mount()`, `unmount()` |
| `port_forwards=` | `sb.port_forwards` | `list()`, `add()`, `remove()`, `clear()` |
| `network=` | `sb.network` | `policy`, `update()`, `events()`, `.egress.*`, `.ingress.*` |

### Rules in 30 seconds

- **Ordered first-match rules:** `Egress`/`Ingress` rules evaluate top-to-bottom across `domains`, `cidrs` (`PUBLIC`, `LAN`, or IP/CIDRs), `ports`, and `protocol` (ANDed within a rule, ORed across values/rules).
- **Fake-IP DNS & L7 inspection:** Only allowed domains resolve (disallowed queries return `REFUSED`); `inspect_sni=True` (default) verifies TLS SNI on `:443` and HTTP `Host` on `:80` (blocking ECH/QUIC on domain-inspected flows).
- **SSRF & DNS-rebinding defense:** Domain allow rules default to `PUBLIC` and block private/LAN, IMDS, and host loopback IPs unless explicitly scoped with `cidrs=`.
- **Atomic live updates:** `sb.network.update()` and `sb.network.{egress,ingress}.*` immediately revoke active violating flows; `checkpoint()`/`revert()` do not roll back host network state.
- **Mounts & forwards preserved:** CIFS mounts and declared `Forward(Guest, Host)` tunnels work under any `NetworkPolicy`, including `deny_all()`.

See [Under the Hood](../under-the-hood/07-network-and-isolation.md) for concurrency limits, NAT64 handling, and `inspect_sni=False` tradeoffs.

## Common pattern: install online, run offline

```python
async with UbuntuSandbox(network=NetworkPolicy.public(), save="with-deps") as sb:
    await sb.execute("apt-get update && apt-get install -y python3")

async with Sandbox.load("with-deps") as sb:  # default NetworkPolicy.deny_all()
    async with sb.mounts.mount("/host/code", "/mnt/code"):
        await sb.execute("python3 /mnt/code/main.py")
```
