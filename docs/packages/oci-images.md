# GHCR-Backed Packages & OCI Images

Quicksand's four larger environments (`quicksand-alpine-desktop`, `quicksand-ubuntu-desktop`, `quicksand-agent`, and `quicksand-cua`) are published both as pure-Python PyPI packages (`Sandbox` subclasses) and as multi-arch (`linux/amd64`, `linux/arm64`) OCI container images on GitHub Container Registry (`ghcr.io/microsoft/quicksand/`).

Install the Python package (e.g. `pip install 'quick-sandbox[agent]'`) to get a version-pinned `Sandbox` subclass (`AgentSandbox`, `CuaSandbox`, `AlpineDesktopSandbox`, `UbuntuDesktopSandbox`), or pass the GHCR image reference directly to `Sandbox` or `quicksand run` with no extra `pip install`.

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
from quicksand import PUBLIC, CuaSandbox, Egress, Forward, Guest, Host, NetworkPolicy

async with CuaSandbox(
    memory="2G",
    network=NetworkPolicy(Egress.allow(PUBLIC)),
    port_forwards=[Forward(Host(6080), Guest(6080))],  # noVNC
) as sb:
    result = await sb.execute("python3 -c 'import playwright; print(playwright.__file__)'")
    print(result.stdout)
```

## Tags

- `:<version>` pins each package's own release version (e.g. `quicksand-agent==0.6.0` pins `ghcr.io/microsoft/quicksand/agent:0.6.0`).
- `:latest` tracks the most recently promoted build for that image (from stable releases or promoted image builds on `main` / `release/*`).
- `:sha-<short>` pins an exact repository commit.

Dockerfiles and boot hooks live in `packages/contrib/quicksand-<name>/docker/` in the repository.
