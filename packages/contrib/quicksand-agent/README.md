# Quicksand Agent Sandbox

A standalone pristine image package for [quicksand](https://github.com/microsoft/quicksand) that provides an Ubuntu 24.04 + Python 3.12 environment with common AI agent tools pre-installed. Boots with the shared `quicksand-kernel` package.

## Installation

```bash
quicksand install quicksand-agent
```

## Usage

### Simple (recommended)

```python
import asyncio
from quicksand_agent import AgentSandbox

async def main():
    async with AgentSandbox() as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)

asyncio.run(main())
```

### With custom config

```python
from quicksand_core import Sandbox

async with Sandbox(image="quicksand-agent", memory="4G", cpus=4) as sb:
    result = await sb.execute("pip list")
```

## What's Included

Built on Ubuntu 24.04, this image includes:

- **Python 3.12** virtual environment at `/opt/python` (with `pip`)
- **uv** fast Python package manager
- **build-essential** (gcc, make, etc.)
- **requests** HTTP library
- **pyyaml** YAML parsing
- **ddgs** DuckDuckGo Search API
- **markitdown** Markdown conversion tool

## License

MIT
