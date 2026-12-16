# Desktop Control

*See [Under the Hood: Desktop Control](../under-the-hood/06-desktop-control.md) for how display, keyboard, and mouse are implemented at the QEMU level.*

Desktop sandboxes give agents a full graphical Linux environment. This includes a real desktop with a window manager, browser, and file manager. Agents interact with it through screenshots and programmatic keyboard/mouse input.

## Setup

Use `UbuntuDesktopSandbox` or `AlpineDesktopSandbox` (from `pip install 'quick-sandbox[ubuntu-desktop]'` or `quick-sandbox[alpine-desktop]`):

```python
from quicksand import Sandbox, UbuntuDesktopSandbox

async with UbuntuDesktopSandbox() as sb:
    await sb.screenshot("screen.png")
```

Or pass the GHCR image directly to `Sandbox` with `enable_display=True`:

```python
async with Sandbox(
    image="ghcr.io/microsoft/quicksand/ubuntu-desktop",  # or alpine-desktop
    enable_display=True,                                  # Required for GUI interaction
) as sb:
    await sb.screenshot("screen.png")
```

`UbuntuDesktopSandbox` and `AlpineDesktopSandbox` default to `enable_display=True`, `memory="1G"`, and `cpus=2`. Startup waits for the shipped Xfce desktop to be ready. A headless image does not gain a desktop just by enabling the display.

## Screenshots

```python
await sb.screenshot("screen.png")
```

Captures the running VM's display as a PNG file on the host.

## Keyboard

**Type a string:**
```python
await sb.type_text("hello world")
```

Characters are typed one at a time through the virtual keyboard. Shift is handled automatically for uppercase letters and symbols.

**Press a key or combo:**
```python
from quicksand import Key

await sb.press_key(Key.RET)              # Enter
await sb.press_key(Key.CTRL, Key.C)      # Ctrl+C
await sb.press_key(Key.ALT, Key.F4)      # Alt+F4
await sb.press_key(Key.CTRL, Key.ALT, Key.T)  # Open terminal (Ubuntu)
```

## Mouse

**Move to a position:**
```python
await sb.mouse_move(500, 300)
```

Coordinates are absolute (0-32767 range on each axis). The cursor goes exactly where you point. There is no acceleration and no drift.

**Click:**
```python
await sb.mouse_click("left")
await sb.mouse_click("right")
await sb.mouse_click("left", double=True)  # Double-click
```

**Scroll:**
```python
await sb.mouse_click("wheel-up")
await sb.mouse_click("wheel-down")
```

## Display info

**Get the screen resolution:**
```python
width, height = await sb.query_display_size()
# e.g., (1024, 768)
```

**Inspect the mouse device** (not the cursor coordinates):
```python
mouse = await sb.query_mouse_position()
if mouse:
    print(mouse["name"], mouse["absolute"])
```

**Connect a VNC viewer for debugging:**
```python
print(f"VNC port: {sb.vnc_port}")
# Connect with: vncviewer localhost:{sb.vnc_port}
```

## Desktop images

| Image | Desktop | Browser |
|-------|---------|---------|
| `ghcr.io/microsoft/quicksand/alpine-desktop` | Xfce4 | Chromium |
| `ghcr.io/microsoft/quicksand/ubuntu-desktop` | Xfce4 | Firefox ESR |

Both auto-login (no password prompt) and use software rendering.

## Common patterns

**Screenshot-action loop (CUA agent):**
```python
while not done:
    await sb.screenshot("screen.png")
    action = agent.decide(read_image("screen.png"))

    if action.type == "click":
        await sb.mouse_move(action.x, action.y)
        await sb.mouse_click("left")
    elif action.type == "type":
        await sb.type_text(action.text)
    elif action.type == "key":
        await sb.press_key(*action.keys)
```

**Open a URL in the browser** (start the sandbox with `network=NetworkPolicy.public()` for internet access):
```python
# Ubuntu desktop (run as desktop user so Firefox matches XAUTHORITY ownership;
# detach stdio so execute() returns immediately instead of waiting for EOF)
await sb.execute("firefox-esr 'https://example.com' </dev/null >/dev/null 2>&1 &", user="quicksand")
import asyncio; await asyncio.sleep(3)  # Wait for browser to load
await sb.screenshot("page.png")

# Alpine desktop
await sb.execute("chromium-browser 'https://example.com' </dev/null >/dev/null 2>&1 &", user="quicksand")
```

**Take a screenshot after a command:**
```python
await sb.execute("firefox-esr /mnt/data/document.pdf </dev/null >/dev/null 2>&1 &", user="quicksand")
import asyncio; await asyncio.sleep(2)
await sb.screenshot("document.png")
```
