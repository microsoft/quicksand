"""Run an interactive shell in a sandbox."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Literal

    from quicksand_core._types import Forward, NetworkPolicy, NetworkRule

GLOBAL_SAVES_DIR = Path.home() / ".quicksand" / "sandboxes"


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the run subcommand."""
    parser = subparsers.add_parser(
        "run",
        help="Run an interactive shell in a sandbox",
    )
    _add_arguments(parser)


def _add_arguments(parser: argparse.ArgumentParser) -> None:
    """Add run command arguments to the parser."""
    parser.add_argument(
        "image",
        metavar="IMAGE",
        help="Image to boot: OCI ref (python:3.12-slim, oci://..., docker://...), "
        "PyPI image (pypi://quicksand-alpine), local image, save name, or path",
    )
    parser.add_argument(
        "--arch",
        default=None,
        help="Target architecture (e.g. amd64, arm64). "
        "Auto-detected if omitted. Forces TCG emulation when cross-arch.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="NAME_OR_PATH",
        help="Save sandbox state on exit (name or path)",
    )
    parser.add_argument(
        "--memory",
        default="512M",
        help="Memory allocation (default: 512M)",
    )
    parser.add_argument(
        "--cpus",
        type=int,
        default=1,
        help="Number of CPUs (default: 1)",
    )
    parser.add_argument(
        "-v",
        "--mount",
        action="append",
        metavar="HOST:GUEST",
        help="Mount host directory into sandbox (can be repeated)",
    )
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Disable the virtual NIC (air-gapped; no CIFS mounts or port forwards; "
        "omit or use --egress deny_all to block internet while keeping mounts/forwards)",
    )
    parser.add_argument(
        "--egress",
        action="append",
        metavar="TARGET",
        help="Outbound egress policy TARGET: 'deny_all' (default), 'public', 'lan', "
        "'allow_all' (public + lan), a domain pattern (e.g. pypi.org, *.example.com), "
        "or an IP/CIDR (can be repeated)",
    )
    parser.add_argument(
        "--ingress",
        action="append",
        metavar="CIDR",
        help="Restrict host->guest (-p) callers to CIDR allowlist (can be repeated; "
        "omitted allows all callers reaching declared -p listeners)",
    )
    parser.add_argument(
        "-p",
        "--port",
        action="append",
        metavar="[HOST_ADDR:]HOST_PORT:[GUEST_ADDR:]GUEST_PORT",
        help="Expose guest port GUEST_PORT on the host at HOST_ADDR:HOST_PORT "
        "(default HOST_ADDR 127.0.0.1; can be repeated)",
    )
    parser.add_argument(
        "-g",
        "--guest-port",
        action="append",
        metavar="[GUEST_ADDR:]GUEST_PORT:[HOST_ADDR:]HOST_PORT",
        help="Expose host port HOST_PORT inside the guest at GUEST_ADDR:GUEST_PORT "
        "(default GUEST_ADDR 10.0.2.101, HOST_ADDR 127.0.0.1; can be repeated). "
        "Works without internet access.",
    )
    parser.add_argument(
        "--boot-timeout",
        type=float,
        default=None,
        help="Boot timeout in seconds",
    )
    parser.add_argument(
        "--accel",
        choices=["auto", "kvm", "hvf", "whpx", "tcg", "none"],
        default=None,
        help="Hardware acceleration (default: auto)",
    )
    parser.add_argument(
        "--disk-size",
        default=None,
        help="Resize disk (e.g., '2G', '4G')",
    )
    parser.add_argument(
        "--enable-display",
        action="store_true",
        help="Enable virtual display (VNC) for input injection / screenshots",
    )
    parser.add_argument(
        "--extra-args",
        action="append",
        metavar="ARG",
        help="Extra QEMU argument (can be repeated)",
    )
    parser.add_argument(
        "--log-level",
        choices=["debug", "info", "warning", "error"],
        default="warning",
        help="Log level (default: warning)",
    )


def _resolve_save_name(name: str) -> Path | None:
    """Resolve a save name to an existing save directory.

    Precedence:
    1. Literal path (if contains /)
    2. Directory in project-local sandboxes
    3. Directory in user-global sandboxes

    Returns None if not found.
    """
    if "/" in name or "\\" in name:
        p = Path(name)
        return p if p.exists() else None

    for base_dir in [Path.cwd() / ".quicksand" / "sandboxes", GLOBAL_SAVES_DIR]:
        candidate = base_dir / name
        if candidate.exists():
            return candidate

    return None


def _save_output_path(name: str) -> Path:
    """Resolve an output save name to a path (for writing).

    Literal paths are used as-is. Plain names go to ~/.quicksand/sandboxes/<name>/.
    """
    if "/" in name or "\\" in name:
        return Path(name)
    return GLOBAL_SAVES_DIR / name


def _parse_forward(spec: str, *, guest_to_host: bool) -> Forward:
    """Parse a ``-p`` or ``-g`` spec into a :class:`Forward`.

    Both flags share one shape, ``[SRC_ADDR:]SRC_PORT:[DST_ADDR:]DST_PORT``.
    ``-p`` reads it as host then guest, ``-g`` as guest then host. Omitted
    addresses take the endpoint defaults.

    Raises ``ValueError`` with a user-facing message on malformed input.
    """
    from quicksand_core._types import Forward, Guest, Host

    parts = spec.split(":")
    try:
        if len(parts) == 2:
            src_addr, src_port, dst_addr, dst_port = None, parts[0], None, parts[1]
        elif len(parts) == 3 and parts[0].isdigit():
            src_addr, src_port, dst_addr, dst_port = None, parts[0], parts[1], parts[2]
        elif len(parts) == 3:
            src_addr, src_port, dst_addr, dst_port = parts[0], parts[1], None, parts[2]
        elif len(parts) == 4:
            src_addr, src_port, dst_addr, dst_port = parts
        else:
            raise ValueError("wrong number of fields")

        if guest_to_host:
            src = Guest(src_addr, int(src_port)) if src_addr else Guest(int(src_port))
            dst = Host(dst_addr, int(dst_port)) if dst_addr else Host(int(dst_port))
        else:
            src = Host(src_addr, int(src_port)) if src_addr else Host(int(src_port))
            dst = Guest(dst_addr, int(dst_port)) if dst_addr else Guest(int(dst_port))
        return Forward(src, dst)
    except ValueError as e:
        raise ValueError(f"{spec} ({e}; expected [SRC_ADDR:]SRC_PORT:[DST_ADDR:]DST_PORT)") from e


def _resolve_network(
    *,
    no_network: bool = False,
    egress: list[str] | None = None,
    ingress: list[str] | None = None,
    has_port_forwards: bool = False,
) -> NetworkPolicy | Literal[False]:
    """Build a ``SandboxConfig.network`` value from CLI network flags."""
    from quicksand_core import LAN, PUBLIC, Egress, Ingress, NetworkPolicy

    egress_specs = egress or []
    ingress_specs = ingress or []

    if no_network:
        conflicts: list[str] = []
        if egress_specs:
            conflicts.append("--egress")
        if ingress_specs:
            conflicts.append("--ingress")
        if has_port_forwards:
            conflicts.append("-p/--port or -g/--guest-port")
        if conflicts:
            raise ValueError(f"--no-network cannot be combined with {', '.join(conflicts)}")
        return False

    rules: list[NetworkRule] = []
    has_deny_all = False
    for raw in egress_specs:
        norm = raw.strip().lower()
        if norm in {"deny_all", "deny-all"}:
            has_deny_all = True
            continue
        if norm in {"allow_all", "allow-all"}:
            rules.append(Egress.allow(PUBLIC, LAN))
        elif norm == "public":
            rules.append(Egress.allow(PUBLIC))
        elif norm == "lan":
            rules.append(Egress.allow(LAN))
        else:
            rules.append(Egress.allow(raw))
    if has_deny_all and rules:
        raise ValueError("--egress deny_all cannot be combined with other --egress targets")
    if ingress_specs:
        rules.append(Ingress.allow(*ingress_specs))
        rules.append(Ingress.deny())
    return NetworkPolicy(rules) if rules else NetworkPolicy.deny_all()


def cmd(args: argparse.Namespace) -> int:
    """Run an interactive shell in a sandbox."""
    return asyncio.run(_cmd_async(args))


async def _cmd_async(args: argparse.Namespace) -> int:
    """Async implementation of the run command."""
    import logging

    from quicksand_core import Mount, Sandbox
    from quicksand_core.host import Accelerator

    # Configure logging
    level = getattr(logging, args.log_level.upper())
    logging.basicConfig(level=level, format="%(name)s: %(message)s")

    # Parse mounts
    mounts: list[Mount] = []
    if args.mount:
        for mount_str in args.mount:
            if ":" not in mount_str:
                print(f"Invalid mount format: {mount_str} (expected HOST:GUEST)", file=sys.stderr)
                return 1
            host_path, guest_path = mount_str.split(":", 1)
            mounts.append(Mount(host=host_path, guest=guest_path))

    # Parse port forwards (both directions share one list)

    port_forwards: list[Forward] = []
    for flag, specs in (("-p", args.port or []), ("-g", args.guest_port or [])):
        for spec in specs:
            try:
                port_forwards.append(_parse_forward(spec, guest_to_host=(flag == "-g")))
            except ValueError as e:
                print(f"Invalid {flag} forward: {e}", file=sys.stderr)
                return 1

    try:
        network = _resolve_network(
            no_network=args.no_network,
            egress=args.egress,
            ingress=args.ingress,
            has_port_forwards=bool(port_forwards),
        )
    except ValueError as e:
        print(f"Invalid network configuration: {e}", file=sys.stderr)
        return 1

    # Resolve accelerator
    _accel_map = {
        "kvm": Accelerator.KVM,
        "hvf": Accelerator.HVF,
        "whpx": Accelerator.WHPX,
        "tcg": Accelerator.TCG,
    }
    accel: Accelerator | str | None = "auto"
    if args.accel is not None:
        if args.accel == "auto":
            accel = "auto"
        elif args.accel == "none":
            accel = None
        else:
            accel = _accel_map[args.accel]

    # Common config kwargs
    config_kwargs: dict = {
        "memory": args.memory,
        "cpus": args.cpus,
        "mounts": mounts,
        "network": network,
        "port_forwards": port_forwards,
        "extra_qemu_args": args.extra_args or [],
        "accel": accel,
        "enable_display": args.enable_display,
    }
    if args.boot_timeout is not None:
        config_kwargs["boot_timeout"] = args.boot_timeout
    if args.disk_size is not None:
        config_kwargs["disk_size"] = args.disk_size
    if args.arch is not None:
        config_kwargs["arch"] = args.arch

    # Unified image resolution: base name, save name, packaged image, or path
    image = args.image
    sb = Sandbox(image=image, **config_kwargs)

    # Start sandbox and run interactive shell
    label = image
    print(f"Starting {label} sandbox...")
    await sb.start()

    try:
        print("Welcome to quicksand! Type 'exit' to quit.\n")
        await _run_interactive_shell(sb)
    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        if args.output:
            print(f"\nSaving as: {args.output}...")
            await sb.save(args.output)
            print(f"Saved: {args.output}")
        print("\nStopping sandbox...")
        await sb.stop()

    return 0


async def _run_interactive_shell(sb) -> None:
    """Run an interactive shell loop."""
    with contextlib.suppress(ImportError):
        import readline  # noqa: F401 - enables line editing in input()

    while True:
        try:
            command = input("$ ")
        except EOFError:
            # Ctrl+D
            break

        if not command.strip():
            continue

        if command.strip() in ("exit", "quit"):
            break

        last_char = ""
        last_stream = sys.stdout

        def _write(chunk: str, *, stream=sys.stdout) -> None:
            nonlocal last_char, last_stream
            if chunk:
                last_char = chunk[-1]
                last_stream = stream
                print(chunk, end="", file=stream, flush=True)

        try:
            await sb.execute(
                command,
                on_stdout=_write,
                on_stderr=lambda s: _write(s, stream=sys.stderr),
            )
            if last_char and last_char != "\n":
                print(file=last_stream, flush=True)
        except KeyboardInterrupt:
            print("^C")
