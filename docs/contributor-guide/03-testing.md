# Testing

## Running tests

```bash
uv run poe test                  # Unit tests (no QEMU needed)
uv run poe test:integration      # Integration tests (needs QEMU + images)
uv run poe ci                    # Full CI: check + test

# Specific file or test
uv run pytest tests/unit/test_core_config.py
uv run pytest tests/unit/test_core_config.py::test_default_config -v
```

## Writing a unit test

Unit tests go in `tests/unit/`. They don't need QEMU. Mock dependencies as needed.

```python
def test_my_feature():
    from quicksand_core import SandboxConfig
    config = SandboxConfig(image="ubuntu", memory="1G")  # SandboxConfig for internal/unit testing
    assert config.memory == "1G"
```

## Writing an integration test

Integration tests go in `tests/integration/`. They boot real VMs.

```python
import pytest

@pytest.mark.integration
async def test_my_feature(tmp_dir):
    async with Sandbox(image="ubuntu") as sb:
        result = await sb.execute("echo hello")
        assert result.exit_code == 0
        assert "hello" in result.stdout
```

## Markers

| Marker | Use when |
|--------|----------|
| `@pytest.mark.integration` | Test needs QEMU — skipped by `poe test` |
| `@pytest.mark.slow` | Test takes significant time |
| `@pytest.mark.docker` | Test needs Docker daemon |

Skip conditions (`skip_no_qemu`, `skip_no_docker`, `skip_no_mke2fs`) are in `tests/conftest.py`.

## Streaming stdin integration

The stdin integration tests exercise both virtio-serial and HTTP. They require
an image rebuilt with a guest agent that advertises `stdin_streaming`; older
images skip these cases. To use a local save containing the updated agent:

```bash
QUICKSAND_STDIN_TEST_IMAGE=/path/to/updated-save \
  uv run pytest tests/integration/execution/test_stdin.py -v
```

## Pristine kernel and Docker image integration

- `tests/integration/kernel/` (`test_kernel_boot.py`, `test_native_ops.py`) boots unmodified container images (such as Alpine and distroless) with `quicksand-kernel` and exercises `quicksand-init`, on-demand `modprobe`, argv execution, and native `mount`/`resize_fs`/`sync`/`fstrim` RPCs. Requires QEMU, Docker, and built `quicksand-kernel` artifacts (`uv build --package quicksand-kernel`).
- `tests/integration/dev/test_from_docker.py` tests `quicksand dev build-image` end-to-end against Docker.
- Rust unit tests for `quicksand-guest-agent` and `quicksand-init` live in `packages/dev/quicksand-image-tools/quicksand_image_tools/quicksand-guest-agent/` and run via `cargo test --bins` (or inside `rust:alpine` via Docker).
