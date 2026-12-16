# Running Commands

*See [Under the Hood: Running Commands](../under-the-hood/03-running-commands.md) for how commands reach the VM through the guest agent.*

## Basic execution

```python
result = await sb.execute("ls /")
print(result.stdout)      # "bin\nboot\ndev\netc\n..."
print(result.stderr)      # "" (empty if no errors)
print(result.exit_code)   # 0
```

`execute()` runs a command inside the VM and waits for it to finish. It returns an `ExecuteResult` with `stdout`, `stderr`, and `exit_code`.

## Running without a shell (argv form)

Pass a list of strings to run a program directly, bypassing `/bin/sh`:

```python
result = await sb.execute(["/usr/bin/python3", "-c", "print('hi')"])
```

This avoids shell quoting issues and works on distroless or scratch images that do not include `/bin/sh`. The `shell=` parameter applies only to string commands and is ignored when a list is passed.

## Docker image ENV, WORKDIR, and `image_config`

For OCI container images, pre-built images, and local images built with `quicksand dev build-image`, Quicksand exposes the image's `ENV`, `WORKDIR`, `USER`, `ENTRYPOINT`, and `CMD` on the running sandbox as `sb.image_config`:

```python
if sb.image_config and sb.image_config.default_command:
    result = await sb.execute(sb.image_config.default_command)
```

`execute()` merges `env=` over the image's `ENV` and defaults `cwd` to the image's `WORKDIR`. The image's `USER` is recorded, not applied automatically. Pass `user=sb.image_config.user` to use it. With `user=` set, the default working directory is the user's home instead.

## Options

```python
result = await sb.execute(
    "make test",
    timeout=300,               # Max execution time in seconds (default: 30)
    cwd="/home/user/project",  # Explicit working directory
    shell="/bin/bash",         # Shell to use for string commands (default: /bin/sh)
    env={"CI": "1"},           # Extra environment variables (merged with image ENV)
    user="1000:1000",          # Optional username, UID, or user:group / uid:gid
)
```

## Checking success

```python
result = await sb.execute("apt install -y nonexistent-package")
if result.exit_code != 0:
    print(f"Failed: {result.stderr}")
```

An `exit_code` of 0 means success. A nonzero command exit is a result, not an exception. If a signal terminates the guest process, the exit code is 128 plus the signal number. If the guest agent or transport reports an error, `exit_code` is `-1`. Exceptions from your output callbacks or input producer still propagate.

## Streaming output

For long-running commands, you can get output as it arrives instead of waiting for the command to finish:

```python
def on_stdout(chunk: str):
    print(f"[stdout] {chunk}", end="")

def on_stderr(chunk: str):
    print(f"[stderr] {chunk}", end="")

result = await sb.execute(
    "echo starting; sleep 1; echo finished",
    on_stdout=on_stdout,
    on_stderr=on_stderr,
)
```

The callbacks receive chunks as the command runs. By default, `ExecuteResult` retains the
same stdout and stderr, even if a host timeout or dropped connection interrupts
the stream. In that case, `exit_code` is `-1` and Quicksand appends the error
message to `stderr`, delivering it once as the last `on_stderr` chunk. You don't
need to print `result.stderr` again.

For large outputs, set `capture_output=False` to avoid buffering chunks sent
to callbacks. For example, supplying only `on_stdout` still captures `stderr`.
If you supply `on_stderr`, read guest diagnostics such as command timeouts
from that callback. A separate error response, such as a failed stdin write
or dropped connection, still contributes its message to `result.stderr`.

## Streaming stdin

Pass an async iterable of byte chunks to feed a running command incrementally:

```python
async def input_chunks():
    yield b"first line\n"
    yield b"second line\n"

result = await sb.execute(
    "cat",
    stdin=input_chunks(),
    on_stdout=lambda chunk: print(chunk, end=""),
)
```

The producer is advanced as the guest accepts input, rather than being buffered
in full. Output callbacks run concurrently, so the producer can wait for output
before supplying its next chunk. Finishing the iterable closes stdin (EOF).

For small inputs, `stdin` also accepts `bytes` or a UTF-8 string:

```python
result = await sb.execute("wc -c", stdin=b"hello")
result = await sb.execute("cat", stdin="hello\n")
result = await sb.execute("cat", stdin=b"")  # Send EOF immediately
```

Async iterables must yield `bytes`, including for binary data. Quicksand splits
large chunks automatically. Omitting `stdin` preserves the usual execution
behavior.

Quicksand stops requesting input when the command exits. An outstanding read can
still finish while the HTTP response is being released. Quicksand interrupts it
on release or at the command deadline, whichever comes first. Wait for `execute()`
to finish before reusing the input source.

When you pass `stdin`, the guest agent stops the rest of the command's process
group when the command exits, times out, or is cancelled. If a stdin request
returns an error, Quicksand reports it through
`stderr` and `exit_code` as above and requests cancellation immediately. It doesn't
retry the write because the command may already have received the bytes.

The producer has a short grace period to close, independent of the command timeout.
Keep cleanup in the producer's `finally` block brief and let cancellation propagate.
Quicksand can interrupt a stalled `aclose()`. Exceptions that escape the input
producer still propagate to the caller.

## Running as separate users

Create guest OS accounts when multiple workloads should have separate home
directories and file ownership within one VM:

```python
alice = await sb.create_user("alice")
result = await alice.execute("cat > input.txt", stdin=b"hello\n")
print(alice.uid, alice.gid, alice.home)

# Equivalent explicit user selection:
result = await sb.execute("cat input.txt", user="alice")

await sb.delete_user("alice")  # Stops the user's processes and removes its home
```

The guest sets `HOME`, `USER`, and `LOGNAME` after applying `env=`. Names must
exist in the guest. A numeric UID without a matching account defaults to GID 0
and `HOME=/`; pass an explicit pair such as `"65532:65532"` to select the GID.
An explicit group or an unmapped UID clears supplementary groups.
`SandboxUser.execute()` accepts the same stdin and output-streaming options as
`Sandbox.execute()`.

Usernames must match `[a-z_][a-z0-9_-]*` and contain at most 32 characters.
Pass `remove_home=False` to `delete_user()` to keep the home directory. These are
ordinary OS accounts sharing one VM, not separate VM isolation boundaries.

## Multi-step workflows

Commands run in independent shell sessions. There's no persistent shell state between calls. Use `&&` to chain commands, or write a script.

```python
# Each execute() is a fresh shell — cd doesn't persist
await sb.execute("cd /tmp")
result = await sb.execute("pwd")  # back to the default working directory

# Use && to chain commands in one shell session
result = await sb.execute("cd /tmp && pwd")  # "/tmp"

# Or use cwd= for a working directory
result = await sb.execute("pwd", cwd="/tmp")  # "/tmp"
```

## Common patterns

**Install packages** (Ubuntu with `network=NetworkPolicy.public()`):
```python
await sb.execute("apt update && apt install -y python3 git curl")
```

**Run a script from a mounted directory:**
```python
handle = await sb.mount("/host/scripts", "/mnt/scripts")
result = await sb.execute("bash /mnt/scripts/setup.sh")
```

**Check if something is installed:**
```python
result = await sb.execute("which python3")
installed = result.exit_code == 0
```

**Capture JSON output:**
```python
import json
result = await sb.execute("""echo '{"status": "ready"}'""")
data = json.loads(result.stdout)
```
