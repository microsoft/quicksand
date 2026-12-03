# Quicksand CUA Sandbox

A standalone pristine image package for [quicksand](https://github.com/microsoft/quicksand) that provides browser automation via Playwright and Chromium with a VNC-accessible virtual display. Boots with the shared `quicksand-kernel` package.

## Installation

```bash
quicksand install quicksand-cua
```

## Usage

### Simple (recommended)

```python
import asyncio
from quicksand_cua import CuaSandbox

async def main():
    async with CuaSandbox() as sb:
        # Xvfb, x11vnc, noVNC, and Chromium start automatically via /etc/quicksand/boot
        result = await sb.execute("python3 -c 'from playwright.sync_api import sync_playwright; print(\"OK\")'")
        print(result.stdout)

asyncio.run(main())
```

### With custom config

```python
from quicksand_core import Sandbox

async with Sandbox(image="quicksand-cua", memory="4G", cpus=4) as sb:
    result = await sb.execute("chromium --version")
```

## What's Included

Everything from [quicksand-agent](../quicksand-agent) (Python 3.12, uv, requests, pyyaml, ddgs, markitdown), plus:

- **Xvfb** virtual framebuffer (display `:0`, 1280x1024x24)
- **x11vnc** VNC server on port 5901
- **Playwright** browser automation library
- **Chromium** browser (installed via Playwright)
- **noVNC** web client on port 6080
- **Fonts** (Liberation, Noto Color Emoji)
- **flake8** Python linter (`7.1.1`)
- **findutils** (`find`, `xargs`, `locate`)
- **file** (`file` command for content-type detection)

All services (Xvfb, x11vnc, websockify/noVNC, and Chromium) are started automatically at boot by `/etc/quicksand/boot` (run by `quicksand-init`, with boot hook lifecycle messages written to `/var/log/quicksand-boot.log`) rather than systemd units. When launching Playwright Chromium directly, pass `executable_path="/usr/local/bin/chromium"` (or `channel="chromium"`) to use the bundled full Chromium binary, as Playwright's separate headless shell is pruned to save space.

## License

MIT
