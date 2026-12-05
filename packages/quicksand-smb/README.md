# Quicksand SMB

Pure-Python SMB3 server for [quicksand](https://github.com/microsoft/quicksand) host-guest directory mounts. Zero dependencies.

Supports three transports. On macOS and Linux with `quicksand-net` (default), `quicksand-core` spawns a dedicated per-sandbox child subprocess listening on a private mode-0600 Unix domain socket (`--unix-socket`), opening zero host TCP ports. On Windows, `quicksand-core` serves it in-process via `serve_socket` on a loopback-only TCP listener, so no Administrator rights are required. Legacy inetd mode (stdin/stdout via QEMU `guestfwd`) is also supported.

## Usage

Not intended to be used directly. `quicksand-core` invokes it as a subprocess:

```
python -m quicksand_smb --config /path/to/shares.json
```

The share orchestration (add/remove shares, lifecycle) is managed by `quicksand-core`'s `SMBServer` ABC in `quicksand_core/host/smb.py`.

## License

MIT
