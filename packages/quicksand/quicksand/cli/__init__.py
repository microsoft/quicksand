"""Quicksand CLI - run sandboxes from the command line."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import clean, dev, list_extras, pull, qemu, run


def _resolve_prog() -> str:
    """Return the CLI program name matching the invoked entry point."""
    argv0 = Path(sys.argv[0]).stem if sys.argv else ""
    if argv0 in {"quicksand", "quick-sandbox"}:
        return argv0
    return "quicksand"


def main(argv: list[str] | None = None) -> int:
    """Main entry point for the quicksand CLI."""
    parser = argparse.ArgumentParser(
        prog=_resolve_prog(),
        description=(
            "Run any Docker or OCI container in a hardware-isolated Linux VM, "
            "without requiring Docker."
        ),
    )
    subparsers = parser.add_subparsers(dest="command")

    # Register subcommands
    run.register(subparsers)
    pull.register(subparsers)
    list_extras.register(subparsers)
    clean.register(subparsers)
    qemu.register(subparsers)
    dev.register(subparsers)

    from .. import benchmark as benchmark_mod

    benchmark_mod.register(subparsers)

    args = parser.parse_args(argv)

    if args.command == "run":
        return run.cmd(args)
    elif args.command == "pull":
        return pull.cmd(args)
    elif args.command == "list":
        return list_extras.cmd(args)
    elif args.command == "qemu":
        return qemu.cmd(args)
    elif args.command == "clean":
        return clean.cmd(args)
    elif args.command == "dev":
        return dev.cmd(args)
    elif args.command == "benchmark":
        from .. import benchmark as benchmark_mod

        return benchmark_mod.cmd(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
