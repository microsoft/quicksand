# Quicksand Alpine

This package bundles a pre-built Alpine Linux 3.23 VM image for the [quicksand](https://github.com/microsoft/quicksand) agent harness. No downloads required after installation.

Alpine is lightweight and boots quickly, making it ideal for AI agents that need fast sandbox startup.

## Why Alpine?

Alpine Linux is a lightweight distribution that offers:
- **Smaller image size**: ~8 MB wheel published directly on PyPI (vs ~48 MB for Ubuntu; both share the ~15 MB `quicksand-kernel`)
- **Faster boot time**: Less to load means quicker startup (~0.37s p50 with HVF)
- **Minimal attack surface**: Only essential packages included
- **musl libc**: Smaller, simpler C library

Use Alpine when you need fast, lightweight sandboxes. Use Ubuntu when you need broader package compatibility or glibc-dependent software.

## Installation

```bash
pip install 'quick-sandbox[alpine]'
```

Or boot/pre-cache directly without installing the extra:

```bash
quicksand run pypi://quicksand-alpine
quicksand pull pypi://quicksand-alpine
```

## Usage

### Simple (recommended)

```python
import asyncio
from quicksand import AlpineSandbox

async def main():
    async with AlpineSandbox() as sb:
        result = await sb.execute("cat /etc/os-release")
        print(result.stdout)

asyncio.run(main())
```

### With custom config

```python
from quicksand import AlpineSandbox

async with AlpineSandbox(memory="512M", cpus=2) as sb:
    result = await sb.execute("uname -a")
```

Or using `Sandbox` directly with an explicit `pypi://` reference:

```python
from quicksand import Sandbox

async with Sandbox(image="pypi://quicksand-alpine", memory="512M", cpus=2) as sb:
    result = await sb.execute("uname -a")
```

## What's Included

The Alpine 3.23 image includes:
- BusyBox shell and core utilities
- `curl` and `ca-certificates`
- Booted via `quicksand-kernel` (`quicksand-init` + guest agent)

## Installing Additional Packages

Alpine uses `apk` for package management (enable outbound network access with `NetworkPolicy.public()`):

```python
from quicksand import AlpineSandbox, NetworkPolicy

async with AlpineSandbox(network=NetworkPolicy.public()) as sb:
    await sb.execute("apk add --no-cache git nodejs npm")
    result = await sb.execute("node --version")
    print(result.stdout)
```

## License

MIT
