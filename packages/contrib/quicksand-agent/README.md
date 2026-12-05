# quicksand-agent

Pre-configured Ubuntu 24.04 Python 3.12 AI agent sandbox for [quicksand](https://github.com/microsoft/quicksand).

This package is a lightweight pure-Python wrapper whose `AgentSandbox` pulls the version-matched multi-arch OCI image from `ghcr.io/microsoft/quicksand/agent` on first use and caches it locally.

## Installation

```bash
pip install 'quick-sandbox[agent]'
```

## Usage

```python
import asyncio
from quicksand import AgentSandbox

async def main():
    async with AgentSandbox() as sb:
        result = await sb.execute("python3 --version")
        print(result.stdout)

asyncio.run(main())
```
