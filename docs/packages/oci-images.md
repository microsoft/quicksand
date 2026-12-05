# Pre-built OCI Images (GHCR)

Quicksand publishes its larger (>100 MB) pre-built environments as multi-arch (`linux/amd64`, `linux/arm64`) OCI container images on GitHub Container Registry (`ghcr.io/microsoft/quicksand/`).

Pass the image reference directly to `Sandbox` or `quicksand run`. No Docker daemon or extra `pip install` is required.

| Image | Reference | What is it |
|-------|-----------|------------|
| Alpine Desktop | `ghcr.io/microsoft/quicksand/alpine-desktop` | Alpine 3.23 + Xorg + Xfce4 + Chromium |
| Ubuntu Desktop | `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Ubuntu 24.04 + Xorg + Xfce4 + Firefox ESR |
| Agent | `ghcr.io/microsoft/quicksand/agent` | Ubuntu 24.04 + Python 3.12, uv, build-essential, requests, pyyaml, ddgs, markitdown |
| CUA | `ghcr.io/microsoft/quicksand/cua` | Ubuntu 24.04 + Python 3.12, Xvfb, x11vnc, noVNC, Playwright, Chromium |

## Examples

### Desktop (`ubuntu-desktop` / `alpine-desktop`)

```python
from quicksand import Key, Sandbox

async with Sandbox(
    image="ghcr.io/microsoft/quicksand/ubuntu-desktop",
    enable_display=True,
    memory="1G",
) as sb:
    await sb.screenshot("screen.png")
    await sb.type_text("hello world")
    await sb.press_key(Key.RET)
```

### Agent (`agent`)

```python
from quicksand import Sandbox

async with Sandbox(image="ghcr.io/microsoft/quicksand/agent") as sb:
    result = await sb.execute("python3 --version && uv --version")
    print(result.stdout)
```

### Browser Automation (`cua`)

```python
from quicksand import PUBLIC, Egress, Forward, Guest, Host, NetworkPolicy, Sandbox

async with Sandbox(
    image="ghcr.io/microsoft/quicksand/cua",
    memory="2G",
    network=NetworkPolicy(Egress.allow(PUBLIC)),
    port_forwards=[Forward(Host(6080), Guest(6080))],  # noVNC
) as sb:
    result = await sb.execute("python3 -c 'import playwright; print(playwright.__file__)'")
    print(result.stdout)
```

## Tags

- `:latest` tracks the most recently promoted build (from stable releases or promoted image builds on `main` / `release/*`).
- `:<version>` pins a specific `quick-sandbox` release version (e.g. `:0.16.0`).
- `:sha-<short>` pins an exact repository commit.

Dockerfiles and boot hooks live in `images/` in the repository.
