# quicksand-cua

Pre-configured Ubuntu 24.04 browser automation (CUA) sandbox with Playwright, Chromium, Xvfb, x11vnc, and noVNC for [quicksand](https://github.com/microsoft/quicksand).

This package is a lightweight pure-Python wrapper whose `CuaSandbox` pulls the version-matched multi-arch OCI image from `ghcr.io/microsoft/quicksand/cua` on first use and caches it locally.

## Installation

```bash
pip install 'quick-sandbox[cua]'
```

## Usage

```python
import asyncio
from quicksand import CuaSandbox

async def main():
    async with CuaSandbox() as sb:
        result = await sb.execute("python3 -c 'import playwright; print(playwright.__file__)'")
        print(result.stdout)

asyncio.run(main())
```
