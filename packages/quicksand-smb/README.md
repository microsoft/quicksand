# Quicksand SMB

Pure-Python SMB3 server for [quicksand](https://github.com/microsoft/quicksand) host-guest directory mounts. Zero dependencies.

- **macOS and Linux**: `quicksand-core` spawns a dedicated per-sandbox child subprocess listening on a private mode-0600 Unix domain socket (`--unix-socket`), relayed by `quicksand-net` with zero host TCP ports opened.
- **Windows**: `quicksand-core` runs the server in-process via `serve_socket` on a loopback-only (`127.0.0.1`) ephemeral TCP listener, requiring no Administrator privileges.

## Usage

Not intended to be used directly. On macOS and Linux, `quicksand-core` launches it as a subprocess:

```bash
python -m quicksand_smb --config /path/to/shares.json --unix-socket /path/to/smb.sock
```

Share orchestration (adding/removing shares and server lifecycle) is managed by `quicksand-core` in `quicksand_core/host/smb.py`.

## License

MIT
