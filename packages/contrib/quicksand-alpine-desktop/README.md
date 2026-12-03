# Quicksand Alpine Desktop

Minimal Alpine Linux 3.23 desktop VM (Xfce4) for the [quicksand](https://github.com/microsoft/quicksand) agent harness. Lightweight and fast-booting — ideal when you need GUI automation without the overhead of a full Ubuntu desktop.

## Installation

```bash
pip install quick-sandbox
quicksand install alpine-desktop
```

## Usage

```python
import asyncio
from quicksand import Key
from quicksand_alpine_desktop import AlpineDesktopSandbox

async def main():
    async with AlpineDesktopSandbox() as sb:
        await sb.screenshot("desktop.png")
        await sb.type_text("echo hello world")
        await sb.press_key(Key.RET)
        result = await sb.execute("cat /etc/os-release")
        print(result.stdout)

asyncio.run(main())
```

## What's Included

- Alpine 3.23 with Xorg + Xfce4 desktop (auto-started via `/etc/quicksand/boot`, no login prompt)
- Chromium browser (with Mesa software rendering)
- `bash`, `curl`, `ca-certificates`, `sudo`, `e2fsprogs-extra`, `eudev`
- Booted via `quicksand-kernel` (`quicksand-init` + guest agent)

## Default Config

| Setting | Default |
|---------|---------|
| Memory | 1G |
| CPUs | 2 |
| Display | Enabled (always) |
| Boot timeout | 60s |
| Boot | `quicksand-init` + `/etc/quicksand/boot` |
| Wheel size | ~330 MB (+ ~15 MB shared `quicksand-kernel`; GitHub Releases + PyPI stub) |

## License

MIT
