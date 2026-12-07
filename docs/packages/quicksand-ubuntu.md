# Quicksand Ubuntu

This package bundles a pre-built Ubuntu 24.04 VM image for the [quicksand](https://github.com/microsoft/quicksand) agent harness. No downloads required after installation.

Ubuntu is ideal for AI agents that need a full Linux environment with the apt package manager and broad software compatibility.

## Installation

```bash
pip install 'quick-sandbox[ubuntu]'
```

Or boot/pre-cache directly without installing the extra:

```bash
quicksand run pypi://quicksand-ubuntu
quicksand pull pypi://quicksand-ubuntu
```

## Usage

### Simple (recommended)

```python
import asyncio
from quicksand import UbuntuSandbox

async def main():
    async with UbuntuSandbox() as sb:
        result = await sb.execute("cat /etc/os-release")
        print(result.stdout)

asyncio.run(main())
```

### With custom config

```python
from quicksand import UbuntuSandbox

async with UbuntuSandbox(memory="2G", cpus=4) as sb:
    result = await sb.execute("uname -a")
```

Or using `Sandbox` directly with an explicit `pypi://` reference:

```python
from quicksand import Sandbox

async with Sandbox(image="pypi://quicksand-ubuntu", memory="2G", cpus=4) as sb:
    result = await sb.execute("uname -a")
```

## What's Included

The Ubuntu 24.04 image includes:
- Bash and `apt` package manager
- `curl`, `ca-certificates`, `iproute2`, and `iputils-ping`
- Booted via `quicksand-kernel` (`quicksand-init` + guest agent)

## Package Size

The wheel is ~48 MB (+ ~15 MB for the shared `quicksand-kernel` dependency). Because it fits well under PyPI's 100 MB limit, platform wheels are published directly to PyPI. No runtime image downloads are required.

## License

MIT
