# quicksand-ubuntu-desktop

Pre-configured Ubuntu 24.04 Xfce4 + Firefox ESR desktop sandbox for [quicksand](https://github.com/microsoft/quicksand).

This package is a lightweight pure-Python wrapper whose `UbuntuDesktopSandbox` pulls the version-matched multi-arch OCI image from `ghcr.io/microsoft/quicksand/ubuntu-desktop` on first use and caches it locally.

## Installation

```bash
pip install 'quick-sandbox[ubuntu-desktop]'
```

## Usage

```python
import asyncio
from quicksand import Key, UbuntuDesktopSandbox

async def main():
    async with UbuntuDesktopSandbox() as sb:
        await sb.screenshot("desktop.png")
        await sb.type_text("hello world")
        await sb.press_key(Key.RET)
        result = await sb.execute("cat /etc/os-release")
        print(result.stdout)

asyncio.run(main())
```
