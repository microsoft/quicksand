# quicksand-alpine-desktop

Pre-configured Alpine Linux 3.23 Xfce4 + Chromium desktop sandbox for [quicksand](https://github.com/microsoft/quicksand).

This package is a lightweight pure-Python wrapper whose `AlpineDesktopSandbox` pulls the version-matched multi-arch OCI image from `ghcr.io/microsoft/quicksand/alpine-desktop` on first use and caches it locally.

## Installation

```bash
pip install 'quick-sandbox[alpine-desktop]'
```

## Usage

```python
import asyncio
from quicksand import AlpineDesktopSandbox, Key

async def main():
    async with AlpineDesktopSandbox() as sb:
        await sb.screenshot("desktop.png")
        await sb.type_text("hello world")
        await sb.press_key(Key.RET)
        result = await sb.execute("cat /etc/os-release")
        print(result.stdout)

asyncio.run(main())
```
