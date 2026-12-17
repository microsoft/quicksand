# GHCR-Backed Packages & OCI Images

Four larger environments (`quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, and `quicksand-cua`) exceed PyPI's 100 MB wheel limit. Each ships as a tiny pure-Python wrapper on PyPI pinned to a multi-arch (`linux/amd64`, `linux/arm64`) OCI image on `ghcr.io/microsoft/quicksand/`, pulled and cached automatically on first boot without Docker.

Install the extra (e.g. `pip install 'quick-sandbox[agent]'`) for a typed, version-pinned `Sandbox` subclass, or pass the GHCR reference directly to `Sandbox(image=...)` or `quicksand run`.

| Package / extra | Sandbox class | OCI reference | What is it |
|-----------------|---------------|---------------|------------|
| `quicksand-alpine-desktop` (`alpine-desktop`, `desktop`) | `AlpineDesktopSandbox` | `ghcr.io/microsoft/quicksand/alpine-desktop` | Alpine 3.23 + Xorg + Xfce4 + Chromium |
| `quicksand-ubuntu-desktop` (`ubuntu-desktop`) | `UbuntuDesktopSandbox` | `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Ubuntu 24.04 + Xorg + Xfce4 + Firefox ESR |
| `quicksand-agent` (`agent`) | `AgentSandbox` | `ghcr.io/microsoft/quicksand/agent` | Ubuntu 24.04 + Python 3.12, uv, build-essential, requests, pyyaml, ddgs, markitdown |
| `quicksand-cua` (`cua`) | `CuaSandbox` | `ghcr.io/microsoft/quicksand/cua` | Ubuntu 24.04 + Python 3.12, Xvfb, x11vnc, noVNC, Playwright, Chromium |

## Examples

### Desktop (`quicksand-ubuntu-desktop` / `quicksand-alpine-desktop`)

```python
from quicksand import Key, UbuntuDesktopSandbox

async with UbuntuDesktopSandbox() as sb:
    await sb.screenshot("screen.png")
    await sb.type_text("hello world")
    await sb.press_key(Key.RET)
```

### Agent (`quicksand-agent`)

```python
from quicksand import AgentSandbox

async with AgentSandbox() as sb:
    result = await sb.execute("python3 --version && uv --version")
    print(result.stdout)
```

### Browser Automation (`quicksand-cua`)

```python
from quicksand import CuaSandbox, Forward, Guest, Host, NetworkPolicy

async with CuaSandbox(
    memory="2G",
    network=NetworkPolicy.public(),
    port_forwards=[Forward(Host(6080), Guest(6080))],  # noVNC
) as sb:
    result = await sb.execute("python3 -c 'import playwright; print(playwright.__file__)'")
    print(result.stdout)
```

## Tags

- `:<version>` pins each package's own release version (e.g. `quicksand-agent==0.6.0` pins `ghcr.io/microsoft/quicksand/agent:0.6.0`).
- `:latest` tracks the most recently promoted build for that image. Quicksand reuses cached tags by default; use [`--pull=always`](../user-guide/docker-images.md#pull-policies) to check for updates at launch.
- `:sha-<short>` pins an exact repository commit.

Dockerfiles and boot hooks live in `packages/contrib/quicksand-<name>/docker/` in the repository.
