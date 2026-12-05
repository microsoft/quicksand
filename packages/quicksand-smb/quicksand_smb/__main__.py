"""Entry point: python -m quicksand_smb --config /path/to/config.json [--unix-socket PATH]"""

import argparse
import logging
import sys

from . import SMBConfig, serve_stdio, serve_unix_socket


def main() -> None:
    parser = argparse.ArgumentParser(description="quicksand SMB3 server")
    parser.add_argument("--config", required=True, help="Path to JSON config file")
    parser.add_argument(
        "--unix-socket",
        default=None,
        help="Serve concurrent connections on a private mode-0600 Unix domain socket",
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=64,
        help="Maximum concurrent connections when using --unix-socket (default: 64)",
    )
    parser.add_argument(
        "--max-open-fds",
        type=int,
        default=None,
        help="Optional server-wide open file descriptor budget",
    )
    parser.add_argument("--debug", action="store_true", help="Enable debug logging to stderr")
    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(
            level=logging.DEBUG,
            stream=sys.stderr,
            format="%(name)s %(levelname)s: %(message)s",
        )

    config = SMBConfig.from_json_file(args.config)
    if args.unix_socket:
        serve_unix_socket(
            args.unix_socket,
            config,
            config_path=args.config,
            max_connections=args.max_connections,
            max_open_fds=args.max_open_fds,
            ready_stream=sys.stdout,
            watch_stdin=True,
            install_signal_handlers=True,
        )
    else:
        serve_stdio(config, config_path=args.config)


if __name__ == "__main__":
    main()
