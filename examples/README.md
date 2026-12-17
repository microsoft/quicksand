# Quicksand Examples

Each example is a standalone script that can be run directly.

## Installation

First install quicksand (includes bundled QEMU and `quicksand-kernel` by default):

```bash
pip install quick-sandbox
```

With `quick-sandbox` installed, you can boot any `docker://` OCI registry image directly with zero Docker required (e.g. `Sandbox(image="docker://python:3.12-slim")`).

**For most examples (Ubuntu):**
```bash
pip install 'quick-sandbox[ubuntu]'
```

**For Alpine examples:**
```bash
pip install 'quick-sandbox[alpine]'
```

**For custom Dockerfile examples:**
```bash
pip install 'quick-sandbox[dev]'
```

**For desktop examples:**
Install the desktop wrapper (`pip install 'quick-sandbox[ubuntu-desktop]'`) or let `Sandbox(image="ghcr.io/microsoft/quicksand/ubuntu-desktop")` pull directly from GHCR.

**For the AI agent example:**
Use `quicksand-core` 0.17.1 or newer to stream agent and transport errors.
Command output goes to the model provider, including output from read-only workspaces.

```bash
pip install --upgrade quick-sandbox openai
export OPENAI_API_KEY="sk-..."
```

## Examples

| File | Description | Requires |
|------|-------------|----------|
| `simple_usage.py` | Basic command execution | qemu + ubuntu |
| `custom_config.py` | Memory, CPUs, mounts, ports, network | qemu + ubuntu |
| `accelerator_config.py` | Hardware acceleration options | qemu + ubuntu |
| `mounts.py` | Boot-time and hot mounts | qemu + ubuntu |
| `checkpoint_revert.py` | In-session snapshots with revert | qemu + ubuntu |
| `save.py` | Create a named save under `QUICKSAND_HOME` and resume it with `Sandbox.load()` | qemu + ubuntu |
| `save_load_large.py` | Save large packages to an explicit directory and restore by path | qemu + alpine (or GHCR ubuntu-desktop with `--desktop`) |
| `error_handling.py` | Exit codes, stderr, timeouts | qemu + ubuntu |
| `custom_image.py` | Run a local `build-image` result with `PullPolicy.Never` | qemu + dev (Docker) |
| `gui_input.py` | Desktop GUI automation (keyboard, mouse) | qemu (pulls `ghcr.io/microsoft/quicksand/ubuntu-desktop`) |
| `ai_agent.py` | Sandboxed AI agent using the OpenAI Responses API | qemu + `openai` (`OPENAI_API_KEY`, pulls `python:3.12-slim`) |

## Running

```bash
# Run any example directly
python examples/simple_usage.py

# Or from the examples directory
cd examples
python simple_usage.py
```
