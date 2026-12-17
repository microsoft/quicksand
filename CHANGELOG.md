# Changelog

All notable changes to the quicksand project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [quick-sandbox v0.17.0, quicksand-core v0.18.0, quicksand-image-tools v0.9.3, quicksand-kernel v0.2.3, quicksand-alpine v0.12.2, quicksand-ubuntu v0.12.2, quicksand-alpine-desktop v0.11.2, quicksand-ubuntu-desktop v0.11.2, quicksand-agent v0.6.2, quicksand-cua v0.5.2] - 2026-12-17

### Added
- **quick-sandbox, quicksand-core:** Choose when to pull images with `quicksand run --pull=missing|always|never` or `Sandbox(..., pull=PullPolicy.Missing)`. The default checks local builds and cached images first. `PullPolicy.Always` checks the remote source and `PullPolicy.Never` requires a local copy.
- **quicksand-core:** Restore a named save with `Sandbox.load("my-env")` or a directory with `Sandbox.load("./my-env")`.

### Changed
- **quick-sandbox, quicksand-core:** Bare image names no longer search the working directory or select saves. Replace `Sandbox(image="my-env")` with `Sandbox.load("my-env")` for a named save. Explicit paths still work with `image=` and `quicksand run ./my-env`.
- **quick-sandbox, quicksand-core, quicksand-image-tools:** Managed images, saves and caches share `QUICKSAND_HOME` (default `~/.quicksand`). `quicksand clean` only removes recognized managed data. `quicksand dev build-image --workspace` shows the explicit path to launch the build.
- **quicksand-kernel and the six image packages:** Added support for `quicksand-core` 0.18.x while retaining the previously supported core versions.

### Fixed
- **quicksand-core:** Restores check that the backing image matches the saved disk. Host mounts cannot overlap `QUICKSAND_HOME`, even when read-only, and a writable mount cannot cover a read-only mount.

## [quick-sandbox v0.16.3, quicksand-core v0.17.3] - 2026-12-17

### Fixed
- **quicksand-core:** Fixed inconsistent disk validation when restoring saved sandboxes.
- **quick-sandbox:** Requires `quicksand-core>=0.17.3,<0.18.0` so upgrades include the restore fix.

## [quick-sandbox v0.16.2, quicksand-core v0.17.2, quicksand-kernel v0.2.2, quicksand-image-tools v0.9.2] - 2026-12-16

### Added
- **quick-sandbox:** Run `uvx quick-sandbox run python:3.12-slim python3 --version` without installing Docker or adding a project dependency. The existing `quicksand` command remains available (#94).
- **quick-sandbox:** `run [OPTIONS] IMAGE [COMMAND ...]` executes a command directly without a shell, forwards piped stdin, keeps stdout clean for pipelines, and returns the guest exit code. Pass `-e/--env`, `-w/--workdir`, `-u/--user`, and `--timeout` before the image. Omit the command for an interactive prompt (#94).
- **quicksand-core:** `Sandbox.execute()` and `SandboxUser.execute()` accept `capture_output=False` to avoid buffering output sent to callbacks. `pull_oci_image()` and `pull_pypi_image()` accept a `cancel_event` to interrupt image pulls (#94).

### Changed
- **quicksand-kernel, quicksand-image-tools:** The guest agent reports signal exits as 128 plus the signal number. One-shot commands clean up remaining processes in their group on exit. The shared initramfs supplies the update without rebuilding container images (#94).

### Fixed
- **quicksand-core:** HTTP command streaming preserves Unicode line separators in output (#94).
- **quicksand-kernel, quicksand-image-tools:** The guest agent drains output queued at exit without waiting indefinitely on pipes held open by background jobs, and stops command process groups on timeout (#94).

## [quick-sandbox v0.16.1, quicksand-core v0.17.1, quicksand-net v0.1.1, quicksand-smb v0.6.1, quicksand-kernel v0.2.1, quicksand-image-tools v0.9.1, quicksand-alpine v0.12.1, quicksand-ubuntu v0.12.1, quicksand-alpine-desktop v0.11.1, quicksand-ubuntu-desktop v0.11.1, quicksand-agent v0.6.1, quicksand-cua v0.5.1] - 2026-12-15

### Added
- **quick-sandbox:** A [sandboxed AI agent guide](docs/user-guide/09-sandboxing-an-agent.md) and [runnable example](examples/ai_agent.py) use the OpenAI Responses API on the host and stream command output from a disposable VM with outbound access denied by default (#93).

### Changed
- **quick-sandbox:** Requires `quicksand-core>=0.17.1,<0.18.0` so the interactive shell receives the final error diagnostic (#95).
- **Image packages:** Clarified which Alpine and Ubuntu images ship in wheels, how the desktop, agent, and browser environments are pulled from GHCR, and how to use the desktop input APIs (#91).
- **quicksand-image-tools, quicksand-kernel, quicksand-net, quicksand-smb:** Updated documentation for image builds, kernel boot and conversion, network binary lookup, and platform-specific file sharing. No runtime changes in these or the six image packages (#91).

### Removed
- **quick-sandbox:** The `all` extra was removed (#92). Replace `quick-sandbox[all]` with the extras you use, such as `quick-sandbox[ubuntu,agent]`. For all six environments and the image tools, use `quick-sandbox[alpine,ubuntu,alpine-desktop,ubuntu-desktop,agent,cua,dev]`.

### Fixed
- **quicksand-core:** If the guest agent or transport reports an error, `execute()` retains output received so far, appends the diagnostic to `stderr`, delivers it once to `on_stderr`, and returns `exit_code=-1` (#95).
- **quicksand-core:** Failed stdin writes now report the error and request cancellation without retrying the write. Stream cleanup bounds pending reads and preserves exceptions from input producers and output callbacks (#95).
- **quick-sandbox:** The interactive shell no longer repeats stderr on failure or places the next prompt on the same line as unterminated output (#95).

## [quick-sandbox v0.16.0, quicksand-core v0.17.0, quicksand-net v0.1.0, quicksand-smb v0.6.0, quicksand-qemu v0.6.0, quicksand-kernel v0.2.0, quicksand-image-tools v0.9.0, quicksand-alpine v0.12.0, quicksand-ubuntu v0.12.0, quicksand-alpine-desktop v0.11.0, quicksand-ubuntu-desktop v0.11.0, quicksand-agent v0.6.0, quicksand-cua v0.5.0] - 2026-12-07

Host-enforced network egress/ingress policy via the new `quicksand-net` userspace network stack, multi-arch GHCR OCI publishing for >100 MB images, symmetric contrib image packages, unambiguous `Sandbox(image=)` resolution, `quicksand pull`, and inline custom PEP 503 `pypi://` indexes.

### Added
- **quicksand-net v0.1.0 (new):** Static Go (`CGO_ENABLED=0`) host-side userspace network stack built on gVisor `pkg/tcpip` (`netstack`) and attached to QEMU over `-netdev stream`, enforcing host-side egress/ingress rules, Fake-IP (`198.18.0.0/15`) domain allowlisting, anti-DNS-rebinding private/NAT64 IP blocking (with opt-in `cidrs=` IP scoping on domain rules), TLS SNI / HTTP Host inspection, and structured network audit logs (`sb.network.events()`). Bundled on macOS `arm64`/`x86_64` (`universal2`, macOS 13.0+), Linux `x86_64`/`aarch64` (`manylinux_2_17` + `musllinux_1_1`), and Windows `AMD64`/`ARM64` (#82).
- **quicksand-core v0.17.0 / quick-sandbox v0.16.0 (SOLID `NetworkPolicy`, `sb.network`, `sb.port_forwards`, `sb.mounts` API):**
  - Clean separation of VM NIC hardware (`network=False`) from ordered firewall rules (`NetworkPolicy(rules)` / `NetworkPolicy(rule1, ...)` with `Egress.allow`/`deny` and `Ingress.allow`/`deny`), with built-in egress IP-range targets `PUBLIC` and `LAN` and explicit preset factories `NetworkPolicy.deny_all()` (default — denies all outbound egress while allowing host-declared `port_forwards`, CIFS mounts, and live `sb.network` updates), `NetworkPolicy.public()`, `NetworkPolicy.lan()`, and `NetworkPolicy.allow_all()` (bare `NetworkPolicy()` is rejected so callers always choose an explicit preset or rule list) (#82).
  - Pure-AND rule axes (`domains`, `cidrs`, `ports`, `protocol`): scope a domain rule's resolved IPs with `Egress.allow("api.internal", cidrs="10.0.0.0/8", ports=443)` or `Egress.allow("db.local", cidrs=LAN, ports=5432)`, or allow raw CIDRs/targets directly with `Egress.allow(PUBLIC)` / `Egress.allow("10.0.0.0/8")` (#82).
  - CLI `quicksand run` supports `--egress deny_all` (default), `--egress public`, `--egress lan`, `--egress allow_all`, domain/IP/CIDR `--egress` rules, `--ingress` CIDR allowlists, and `--no-network` (#82).
  - Symmetric 1:1 boot/runtime controllers: `network=` ↔ `sb.network` (`policy`, `update`, `egress`, `ingress`, `events`), `port_forwards=` ↔ `sb.port_forwards` (`list`, `add`, `remove` with TCP/UDP and ephemeral `Host(0)`), and `mounts=` ↔ `sb.mounts` (`list`, `mount`, `unmount`), with scoped `async with` support on runtime mutators (#82).
- **quicksand-core v0.17.0 / quick-sandbox v0.16.0 (`quicksand pull` & custom PEP 503 `pypi://` indexes):**
  - Added `quicksand pull <image>` CLI command (`--index-url`, `--extra-index-url`) to pre-fetch `oci://`, `docker://`, and `pypi://` images into the local cache without booting a VM (#90).
  - Added inline custom PEP 503 index support for `pypi://` refs (`pypi://<host>/<path>/<package>[==<version>]`, e.g. `pypi://test.pypi.org/simple/quicksand-alpine`) alongside explicit `index_urls=` on `pull_pypi_image()` (#90).
- **quicksand-smb v0.6.0:** Added `serve_unix_socket` (`python -m quicksand_smb --unix-socket ...`) for per-sandbox subprocess isolation over private mode-0600 Unix domain sockets relayed by `quicksand-net`, along with `max_connections` and hierarchical `OpenFileBudget` FD caps (#82).

### Changed
- **Breaking:** Replaced `NetworkMode` / `SandboxConfig.network_mode` / `Sandbox(network_mode=...)` with `NetworkPolicy` / `SandboxConfig.network` / `Sandbox(network=...)` backed exclusively by `quicksand-net` (removing QEMU SLIRP networking, `quicksand_core.host.dns_proxy`, `quicksand_core._tcp_relay`, `EnvironmentVariables.DNS_PROXY`, and the `dnslib` dependency). Under `NetworkPolicy.public()` (`Egress.allow(PUBLIC)`), TCP and UDP egress (including DNS) to public IPs are forwarded via the host, while external ICMP echo (`ping`) is not proxied and virtual subnet `10.0.2.0/24` destinations (including `10.0.2.2`) always fail closed unless explicitly forwarded via `Forward(Guest(...), Host(...))` (#82).
- **Breaking (image resolution):** `Sandbox(image=...)` is now 100% unambiguous — explicit `oci://` / `docker://` / `pypi://` schemes, explicit paths (`./`, `/`, `~`), or local save/image names; bare package names no longer auto-install from PyPI; schemeless names resolve local images/saves first, then OCI registries (#90).
- **>100 MB images published to GHCR as multi-arch OCI images (`quicksand-alpine-desktop` v0.11.0, `quicksand-ubuntu-desktop` v0.11.0, `quicksand-agent` v0.6.0, `quicksand-cua` v0.5.0):** Pure-Python PyPI wrapper packages (<10 KB) backed by multi-arch (`amd64` + `arm64`) `ghcr.io/microsoft/quicksand/<image>:<version>` OCI images pulled via `oci://` (#88, #90).
- **Symmetric contrib packages (`quicksand-alpine` v0.12.0, `quicksand-ubuntu` v0.12.0, `quicksand-alpine-desktop` v0.11.0, `quicksand-ubuntu-desktop` v0.11.0, `quicksand-agent` v0.6.0, `quicksand-cua` v0.5.0):** Every contrib package exposes a uniform `IMAGE` constant, `pull()`, `resolve_image()`, and `Sandbox` factory; `<100 MB` packages bundle qcow2 disks directly in platform wheels on PyPI while `>100 MB` packages reference their GHCR OCI image (#90).
- **quicksand-qemu v0.6.0:** Removed the legacy `libslirp-dns-proxy.patch` SLIRP DNS proxy patch and custom build hook now that networking uses `quicksand-net` (#82).
- **quicksand-kernel v0.2.0 / quicksand-image-tools v0.9.0:** Updated compatibility constraints for `quicksand-core` v0.17.0, updated scaffold templates and docs for symmetric contrib packages and `quicksand-net` (#82, #90).

### Removed
- **Breaking:** Removed `NetworkMode` (replaced by `network=False`, `NetworkPolicy.deny_all()`, `NetworkPolicy.public()`, `NetworkPolicy.lan()`, `NetworkPolicy.allow_all()`, or custom `NetworkPolicy(rules)`) (#82).
- **Breaking:** Removed `quicksand install`, `quicksand uninstall`, and automatic package installation (`_auto_install.py`). Use `quicksand pull pypi://<package>` or `pip install` explicitly (#90).

## [quick-sandbox v0.15.0, quicksand-core v0.16.0, quicksand-kernel v0.1.1, quicksand-image-tools v0.8.0, quicksand-alpine v0.11.1, quicksand-ubuntu v0.11.1, quicksand-alpine-desktop v0.10.1, quicksand-ubuntu-desktop v0.10.1, quicksand-agent v0.5.1, quicksand-cua v0.4.1] - 2026-12-04

Ergonomic schemeless OCI image references, `oci://` and `pypi://` image schemes, unified `PackagedImageProvider` and Hatchling `quicksand-image` build hook, and removal of legacy pre-`quicksand-kernel` and `.qsi` code paths.

### Added
- **quicksand-core / quick-sandbox:** Improved OCI and PyPI image ergonomics (#87):
  - Schemeless OCI refs (`python:3.12-slim`, `ghcr.io/org/app:v1`) resolve from registries when no local save, image, or package matches. Explicit paths never fall back to OCI.
  - Added the `oci://` scheme alongside `docker://` to force OCI registry resolution and bypass local stores.
  - `pypi://<package>[==<version>]` boots image packages on demand, using an installed match or a wheel cached in `~/.quicksand/cache/pypi/` (`pull_pypi_image`, `parse_pypi_ref`, `is_pypi_ref`, `PypiImageRef`).
  - Bare distribution names (e.g. `"quicksand-alpine"`) resolve installed `quicksand.images` packages before falling back to OCI registries.
- **quicksand-core:** Added `PackagedImageProvider`, eliminating boilerplate `ImageProvider` subclasses across all 6 shipped image packages and `quicksand dev scaffold` (#86).

### Changed
- **quicksand-image-tools v0.8.0 / image packages:** Added a reusable `quicksand-image` Hatchling build hook plugin (`[tool.hatch.build.hooks.quicksand-image]`), removing per-package `hatch_build.py` files and manual wheel/sdist `exclude` lists across all 6 shipped image packages and `quicksand dev scaffold` (#85).
- **quicksand-kernel v0.1.1:** Widened `quicksand-core` dependency range to `>=0.15.0,<0.17.0` and updated documentation (#86, #87).
- **quicksand-core / image packages:** Standardized packaged wheel image paths strictly on `images/<arch>/image.qcow2` and `images/<arch>/manifest.json` (matching the local/OCI directory format) (#86).
- **image packages:** Removed unused `e2fsprogs`/`e2fsprogs-extra` and `cifs-utils` from all base/desktop Dockerfiles, removed the unused `quicksand` user and `sudo` from non-desktop `quicksand-alpine` and `quicksand-ubuntu` images, and removed stale contrib `CHANGELOG.md` files and `.gitattributes` entries (#86).

### Removed
- **Breaking:** Removed portable single-file `.qsi` image archives (`pack_qsi`, `unpack_qsi`, `inspect_qsi`, `is_qsi_path`, `quicksand dev export-image`, `quicksand-image-tools export-image`, and the `.qsi` `-o`/`--force` flags on `build-image`). Use OCI registries (`python:3.12-slim`) or packaged image wheels for sharing images (#84).
- **Breaking:** Removed pre-`quicksand-kernel` legacy paths and deprecated APIs: `PortForward` (use `Forward(Host(...), Guest(...))`), `BaseImageInfo`, `ImageProvider.type`, `ResolvedImage.pristine` / `base_chain_len` / `verified_base_digests`, `SaveManifest.base_layer_sha256s`, `LocalImageManifest.provision_hash`, non-`quicksand-kernel` local image support, shell fallbacks for mounts/resize/sync/argv/env, flat wheel image filename fallbacks, legacy `.tar`/`.tar.gz` save archives, and multi-layer base-chain overlay verification (#86).

## [quick-sandbox v0.14.0, quicksand-core v0.15.0, quicksand-kernel v0.1.0, quicksand-image-tools v0.7.0, quicksand-alpine v0.11.0, quicksand-ubuntu v0.11.0, quicksand-alpine-desktop v0.10.0, quicksand-ubuntu-desktop v0.10.0, quicksand-agent v0.5.0, quicksand-cua v0.4.0] - 2026-12-03

Stable release introducing the shared `quicksand-kernel`, Dockerless `docker://` OCI image booting, unified pristine rootfs images, portable single-file `.qsi` archives, and zero-extra default installation (`pip install quick-sandbox` includes `quicksand-kernel` and platform-matched `quicksand-qemu`).

### Added
- **quicksand-kernel v0.1.0 (new):** A pre-built Linux kernel (Alpine `linux-virt`) and an initramfs carrying `quicksand-init`, the guest agent, `/sbin/mke2fs` (for Dockerless OCI builds), and the virtio, ext4, 9p, and cifs modules (plus `virtio_gpu`, `virtio_input`, `evdev`, `uinput`, `ehci_pci`, `usbhid`, and `hid_generic` for desktop images, loaded on demand via `/run/quicksand/modprobe`). With it, an unmodified container filesystem boots as a quicksand guest with no init system, shell, or agent inside the image. `get_kernel()` returns the artifact paths. (#76, #79, #80)
- **quicksand-core / quick-sandbox (Dockerless OCI images):** `Sandbox(image="docker://<ref>")` (and `pull_oci_image()`, `parse_oci_ref()`, `is_oci_ref()`) pulls OCI container images directly from registries (Docker Hub, GHCR, MCR, ECR, etc.) over HTTPS without Docker installed, merges layer tarballs and OCI whiteouts in Python, and builds a cached ext4 `image.qcow2` inside an ephemeral `quicksand-kernel` VM (`quicksand.mkfs=1`). (#80)
- **quicksand-core / quick-sandbox / quicksand-image-tools (Portable `.qsi` images):** Single-file uncompressed (`ZIP_STORED`) `.qsi` image archives via `quicksand dev build-image <source> -o <file.qsi>`, `quicksand dev export-image <name|dir> -o <file.qsi>`, `pack_qsi()`, `unpack_qsi()`, `inspect_qsi()`, and direct `Sandbox(image="path/to/app.qsi")` / `quicksand run ./app.qsi` execution with content-addressed caching and checkpoint restore support. (#78)
- **quicksand-core / quicksand-image-tools (guest agent):** `execute()` accepts a list of program and arguments, run directly with no shell, so images without `/bin/sh` can run commands. The agent now honors the `shell` field, which older agents silently ignored. New agent endpoints mount and unmount filesystems, grow the root ext4 online, and sync and trim through syscalls; the host uses them for CIFS and 9p mounts, `disk_size`, `save()`, and shutdown when the agent advertises the `mount`, `resize_fs`, and `sync` capabilities. (#76)
- **quicksand-image-tools:** The guest-agent crate gains a second binary, `quicksand-init`, a libc-only static PID 1 used by the `quicksand-kernel` initramfs, with `/etc/quicksand/boot` hook support (logged to `/var/log/quicksand-boot.log`) and `quicksand.mkfs=1` rootfs creation mode. (#76, #79, #80)
- **quicksand-image-tools / quick-sandbox:** `quicksand dev build-image <docker-tag-or-Dockerfile> --name <name>` turns any Docker image or Dockerfile into a pristine local sandbox image stored under `.quicksand/images/<name>/`. `--platform`, `--rebuild`, and `--workspace` control the architecture, cache, and store location. `quicksand dev scaffold <name> [--from IMAGE]` scaffolds a publishable pristine image package. (#76, #79)
- **quicksand-core:** `Sandbox(image=...)` resolves local images from `$CWD/.quicksand/images/<name>/` and `~/.quicksand/images/<name>/`, or from an explicit path to such a directory. Saves made on a local image reload against it. `resolve_packaged_image()` resolves packaged pristine images with shared `quicksand-kernel` and optional `manifest.json` OCI metadata. (#76, #79)
- **quick-sandbox:** `quicksand list` shows local images, and `quicksand clean <name>` removes one local image or save by name. (#76)

### Changed
- **quick-sandbox v0.14.0 (default packaging):** Include `quicksand-kernel` unconditionally and `quicksand-qemu` on supported platforms (macOS `arm64`, Linux `x86_64`/`aarch64`, Windows `AMD64`/`ARM64`) as required dependencies so bare `pip install quick-sandbox` boots `docker://` OCI images immediately. Keep `quicksand-core` pure Python for system-QEMU opt-out (`pip install quicksand-core quicksand-kernel`) and retain `[qemu]`/`[kernel]` extras for backwards compatibility.
- **Breaking: All shipped images unified on pristine rootfs + `quicksand-kernel`:** `quicksand-ubuntu`, `quicksand-alpine`, `quicksand-ubuntu-desktop`, `quicksand-alpine-desktop`, `quicksand-agent`, and `quicksand-cua` are now standalone pristine rootfs packages built via Docker and booted with `quicksand-kernel` (no per-image kernels, systemd/OpenRC init systems, or overlay-on-VM builds). `quicksand-ubuntu` shrinks to ~48 MB and is now published directly on PyPI. All ARM64 and x64 image wheels build on GitHub-hosted runners. (#79)
  - **Breaking (saves):** Existing saves created against older pre-pristine packaged images cannot be loaded onto the new pristine base images (their disk layouts differ). `ImageResolver` rejects pre-digest legacy saves targeting pristine base images with a clear error; recreate saves on the new images.
- **quicksand-image-tools:** `build_image()` builds pristine rootfs qcow2 images (writing an OCI `manifest.json` when `manifest_path` is provided), accepts `platform=` and `forward_python_indexes=`, and uses BuildKit secrets to forward host Python package index configuration without persisting it in the image. (#79)
- **Documentation & package READMEs:** Updated READMEs and docstrings across all packages for Dockerless OCI images, shared `quicksand-kernel`, measured wheel sizes, and simplified installation. (#81)

### Removed
- **Breaking:** Removed `quicksand-base-scaffold` and `quicksand-overlay-scaffold` packages (replaced by `quicksand dev scaffold` / `quicksand-image-tools package init`), the `quicksand-image-tools` `init` and `build-base` commands, the `--provision` / `--pristine` flags on `build-image`, and in-VM overlay build helpers (`build_overlay_image`, `run_python_install`). (#79)

### Fixed
- **quicksand-core:** Anonymous CIFS mounts no longer pass an empty `password=` option, which the kernel rejects ("Bad value for 'password'") when no `mount.cifs` helper is present to strip it, as on pristine images. (#76)
- **quicksand-core:** `Mount`, `SMBServer.add_share()`, and `Sandbox.mount()` now accept `pathlib.Path` / `os.PathLike` host paths cleanly instead of failing JSON serialization.
- **quicksand-image-tools:** Exclude `quicksand-guest-agent/target/` cleanly from built wheels when local Cargo build artifacts exist.

## [quicksand-qemu v0.5.13, quicksand-core v0.14.3, quick-sandbox v0.13.3, quicksand-smb v0.5.5, quicksand-build-tools v0.6.1] - 2026-12-01

Cross-platform display and Windows mounting fixes across Linux x86_64 and Windows hosts.

### Fixed
- **quicksand-qemu v0.5.13 / quicksand-build-tools v0.6.1:** Bundle `vgabios-virtio.bin` (x86_64) and Linux virtio display modules (`hw-display-virtio-gpu.so`, `hw-display-virtio-gpu-pci.so`, `hw-display-virtio-vga.so`) with bundled shared libraries and `$ORIGIN/..` RPATH so desktop images boot cleanly on Linux x86_64. (#72)
- **quicksand-core v0.14.3:** Cache QEMU stderr across `VMProcessManager.get_stderr()` calls and stop falling back to the HTTP guest agent after QEMU has already exited so startup failures report real QEMU errors. (#72)
- **quicksand-core v0.14.3:** Pass an explicit `-k <data_dir>/keymaps/en-us` keymap path when VNC display is enabled so a local `en-us` directory in the working directory (e.g. `C:\Windows\System32\en-us`) cannot shadow the bundled keymap. (#71)
- **quicksand-core v0.14.3 / quicksand-smb v0.5.5:** Enable CIFS mounts on Windows in the default `NetworkMode.MOUNTS_ONLY` mode by forwarding SMB over QEMU's native socket chardev (`-tcp:127.0.0.1:<port>`), sharing the CIFS TCP connection on that single-stream path, quoting Unix `guestfwd` commands, and resetting `SMBSession` state on `NEGOTIATE`. (#33)
- **quicksand-core v0.14.3:** Fail fast with a clear `ValueError` when `type="9p"` mounts are requested on Windows, directing users to CIFS, and document 9p platform support. (#32)

## [quicksand-smb v0.5.4, quicksand-core v0.14.2, quick-sandbox v0.13.2] - 2026-12-01

Hardened host-guest SMB3 share authorization for dynamic unmounts and read-only mounts.

### Security
- **quicksand-smb v0.5.4:** Refresh share authorization under a shared lock before every dispatched SMB operation and immediately revoke existing trees and open handles (without executing pending delete-on-close actions) when a share is removed or its permissions change.
- **quicksand-smb v0.5.4:** Enforce read-only share checks across mutating `CREATE` dispositions (`FILE_SUPERSEDE`, `FILE_CREATE`, `FILE_OVERWRITE`, `FILE_OVERWRITE_IF`, and `FILE_OPEN_IF` on missing targets), `FILE_DELETE_ON_CLOSE`, and write/delete/metadata `DesiredAccess` flags, with a defense-in-depth read-only check in `CLOSE`.
- **quicksand-core v0.14.2 / quick-sandbox v0.13.2:** Publish share configuration updates with per-grant generations under the shared lock and raise dependency minimums to require `quicksand-smb>=0.5.4` and `quicksand-core>=0.14.2`.

## [quicksand-core v0.14.1, quick-sandbox v0.13.1, quicksand-image-tools v0.6.2] - 2026-11-02

Security hardening for the eMudhra/emSign intermediate-CA incident.

### Security
- **quicksand-core / quick-sandbox:** Require patched certificate stores and raise dependency minimums so new installations select the hardened image and tooling packages.
- **quicksand-ubuntu v0.10.2 / quicksand-alpine v0.10.2:** Refresh OS CA stores before network bootstrapping and require incident-patched CA packages.
- **quicksand-agent v0.4.12:** Bootstrap patched uv, pip, and certifi with failure-propagating download and installation steps.
- **quicksand-cua v0.3.14:** Replace Playwright's older bundled Node with checksum-verified Node 24.22.1, persist its selection across reboots, reject stale parent tooling, and install managed Chromium certificate distrust.
- **quicksand-ubuntu-desktop v0.9.12 / quicksand-alpine-desktop v0.9.12:** Explicitly distrust the known compromised intermediates in Firefox ESR and Chromium, including Firefox's first launch before online revocation updates arrive. Shared certificate data covers all 16 known original and cross-signed variants of the eight compromised keys.
- **Documentation:** Update vulnerable dependencies and use a patched Node runtime for builds.

### Fixed
- **quicksand-ubuntu-desktop:** Install Firefox ESR from Mozilla's signed APT repository with a pinned signing-key fingerprint. Repository updates now fail on download errors rather than continuing with stale package metadata.
- **quicksand-image-tools / image packages / scaffolds:** Honor forced security rebuilds instead of reusing cached images; forced Docker builds also refresh parent images and bypass cached layers.

### Changed
- **Release pipeline:** Build x64 images and run checks on GitHub-hosted Ubuntu. ARM64 images continue to use the local macOS runner. Release builds use patched tooling and always request fresh images.
- **quicksand-base-scaffold v0.3.13 / quicksand-overlay-scaffold v0.3.13:** Raise build and runtime dependency minimums to the hardened packages.

Existing guests and saved overlays are not patched by upgrading host packages.
Recreate them from the new images; do not rebase old overlays onto changed base
images. Custom workloads that install PHP still need their own vendor-fixed PHP
packages.

## [quicksand-core v0.14.0, quick-sandbox v0.13.0] - 2026-10-14

Bidirectional port forwarding. Guests can now reach services on the host, and the forwarding API describes both directions with one type.

### Added
- **quicksand-core / quick-sandbox:** `Forward(Host(...), Guest(...))` replaces the single-direction `PortForward`. A `Forward` whose source is a `Host` publishes a guest port on the host, as before. A `Forward` whose source is a `Guest` publishes a host port inside the guest at a guest-facing address (default `10.0.2.101`), so sandboxed code can reach a proxy, database, or API server running on the host. Guest-to-host forwards use QEMU's `guestfwd` with a per-connection relay process, so concurrent connections do not interleave. `SandboxConfig.port_forwards` stays a single list, with `host_forwards` and `guest_forwards` views. (#55)
- **quicksand-core / quick-sandbox:** `Host` and `Guest` endpoints accept a port alone, an address and port, or an `"address:port"` string. Host-side addresses let a forward bind to an interface other than loopback. Configuration validation rejects duplicate host binds, duplicate guest sources, guest-to-host forwards with networking disabled, and collisions with the built-in SMB tunnel address.
- **quick-sandbox CLI:** `quicksand run` gains `-g [GUEST_ADDR:]GUEST_PORT:[HOST_ADDR:]HOST_PORT` for guest-to-host forwards, and `-p` accepts optional host and guest addresses.

### Deprecated
- **quicksand-core / quick-sandbox:** `PortForward(host, guest)` still works but now returns a `Forward` and emits a `DeprecationWarning`. Use `Forward(Host(port), Guest(port))` instead.

### Fixed
- **quicksand-core:** `kernel-irqchip=off` is passed to WHPX only on x86_64 hosts. ARM64 Windows hosts keep a bare `whpx` accelerator argument. (#34)

### Released (dependency updates)
- quicksand-agent v0.4.11, quicksand-alpine v0.10.1, quicksand-alpine-desktop v0.9.11, quicksand-base-scaffold v0.3.12, quicksand-cua v0.3.13, quicksand-image-tools v0.6.1, quicksand-overlay-scaffold v0.3.12, quicksand-ubuntu v0.10.1, and quicksand-ubuntu-desktop v0.9.11. Dependency repins for quicksand-core 0.14. No other changes.

## [quicksand-core v0.13.0, quick-sandbox v0.12.0, quicksand-image-tools v0.6.0] - 2026-09-14

Streaming command input, guest OS accounts, and more reliable mounted-file workflows.

### Added
- **quicksand-core / quick-sandbox:** `execute(stdin=...)` accepts an async iterable of byte chunks, bytes, or a UTF-8 string. Input and output stream concurrently with backpressure, EOF, early-exit cleanup, and process-group cancellation. Both HTTP and virtio-serial are supported. Older images reject stdin explicitly rather than silently ignoring it. (#36)
- **quicksand-core / quick-sandbox:** `create_user()`, `delete_user()`, `SandboxUser`, and `execute(user=...)` support guest OS accounts with separate home directories and file ownership. User-scoped execution applies UID, GID, supplementary groups, environment, and working directory, including when streaming stdin. These accounts share one VM; they are not separate VM isolation boundaries. (#27)
- **quicksand-alpine v0.10.0 / quicksand-ubuntu v0.10.0:** Updated guest agents provide stdin streaming and multi-user execution. Updating the host package alone does not update older or saved guest images.

### Changed
- **quicksand-image-tools / quicksand-alpine / quicksand-ubuntu:** Image freshness checks include the Rust agent source and Cargo manifests, so agent-only changes rebuild cached images.
- **quicksand-build-tools v0.6.0:** Linux callers of `BinaryBundler.set_platform_wheel_tag()` must pass `bin_dir` and include auditwheel in their build dependencies. The QEMU build hook supplies both.
- **Documentation:** Added a command-scoped `core.filemode=false` workaround for synthetic executable bits on CIFS-mounted Git repositories. The host-index deletion reported in #31 did not reproduce and remains unconfirmed.

### Fixed
- **quicksand-core:** Bundled SMB mounts use guest-local CIFS locks so `flock` and SQLite commits work. Native SMB retains server-side byte-range locking. Guest-local locks do not coordinate with host processes, other VMs, or separate mounts. (#44)
- **quicksand-build-tools v0.6.0 / quicksand-qemu v0.5.12:** Linux wheel tags reflect the actual glibc requirements of bundled ELF binaries and libraries instead of always claiming manylinux 2.17 compatibility.
- **quicksand-image-tools / quicksand-agent / quicksand-cua:** Overlay Python installers honor configured host package indexes without putting index URLs in command arguments or persisting index settings in the image.
- **quicksand-core / quicksand-qemu:** Windows ARM64 installer downloads use the upstream year archive after the pinned installer moved out of the current-download directory.

### Released (dependency updates)
- quicksand-agent v0.4.10, quicksand-cua v0.3.12, quicksand-alpine-desktop v0.9.10, quicksand-ubuntu-desktop v0.9.10, quicksand-base-scaffold v0.3.11, and quicksand-overlay-scaffold v0.3.11. Updated dependency ranges pick up the new core, image tooling, and base images.

## [quicksand-alpine v0.9.12] - 2026-09-01

### Changed
- **quicksand-alpine:** Rebuilt the Alpine 3.23 VM image wheels under a new package version so the complete platform set can be published together.

### Fixed
- **quicksand-alpine:** Corrected the package documentation to reflect the minimal image contents: BusyBox, OpenRC, dhcpcd, sudo, and disk-resize tools rather than Python, Bash, iproute2, and ping.

## [quicksand-core v0.12.1, quicksand-smb v0.5.1] - 2026-07-13

Windows polish. Subprocesses no longer flash console windows, CIFS mounts no longer hang on bare-metal WHPX hosts, and repeated SMB directory listings no longer come back empty.

### Fixed
- **quicksand-core:** Every subprocess launched on Windows (QEMU via the reaper wrapper, qemu-img, and the PowerShell helpers) now passes `CREATE_NO_WINDOW`, so console windows no longer flash when Quicksand runs from a windowed or GUI parent. (#28)
- **quicksand-core:** WHPX now always gets `kernel-irqchip=off` instead of only under nested virtualization. On bare-metal Windows hosts the in-kernel irqchip interacted badly with the guest's `noapic` boot parameter and delivered device interrupts unreliably, which made later CIFS mounts hang in the guest kernel until they timed out. (#28)
- **quicksand-smb:** Directory listings on Windows no longer turn up empty after the first query of a reused directory handle. The server stats the full entry path directly instead of relying on the `os.DirEntry` stat cache, which can raise `OSError` once its originating scandir iteration has ended. (#28)

## [quicksand-core v0.12.0, quicksand-smb v0.5.0, quicksand-image-tools v0.5.14] - 2026-07-07

Windows file sharing no longer needs Administrator rights, and SMB remount reliability is fixed on all platforms.

### Added
- **quicksand-smb:** New public `serve_socket(sock, config)` entry point that serves one SMB connection over a connected socket. It complements the existing inetd-style `serve_stdio`. The server now runs on Windows as well, using positional I/O, binary-mode opens, and a statvfs fallback.
- **quicksand-core:** New `QuicksandSMBTCPServer`, the default SMB server on Windows. It runs the pure-Python SMB3 server in-process on a loopback-only TCP listener, so mounts no longer require Administrator rights. The PowerShell `New-SmbShare` implementation (`WindowsSMBServer`) remains available by setting `QUICKSAND_WINDOWS_NATIVE_SMB=1`.
- **quicksand-core:** `PlatformConfig.build_command` accepts a new `agent_socket_port` keyword. The virtio-serial agent channel can now run over a loopback TCP socket, which Windows hosts use instead of a Unix socket path.

### Fixed
- **quicksand-smb:** `FileFsSectorSizeInformation` responses are now the spec-correct 28 bytes instead of 20.
- **quicksand-core:** CIFS mount options always include `nosharesock`. Without it, a mount/unmount/mount cycle wedged because the kernel CIFS client tried to resume a session the server had already closed.
- **quicksand-image-tools:** The guest agent runs commands concurrently, so a timed-out command can no longer wedge the serial channel.
- **quicksand-image-tools:** Image builds tolerate Windows-unstattable rootfs entries and temp-dir cleanup failures.

### Released (no user-visible changes)
- quick-sandbox v0.11.15, quicksand-agent v0.4.9, quicksand-alpine v0.9.10, quicksand-alpine-desktop v0.9.9, quicksand-base-scaffold v0.3.10, quicksand-cua v0.3.11, quicksand-overlay-scaffold v0.3.10, quicksand-ubuntu v0.9.11, quicksand-ubuntu-desktop v0.9.9. Dependency repins for quicksand-core 0.12 and quicksand-smb 0.5.

## [quicksand-core v0.11.14, quicksand-qemu v0.5.11] - 2026-06-22

Stable release of the macOS VPN/split-DNS fix (previously alpha).

### Added
- **quicksand-core:** `SandboxConfig.host_dns_proxy` and a host-side DNS proxy (`quicksand_core.host.dns_proxy.HostDnsProxy`) that resolves guest DNS via the host OS resolver (`getaddrinfo`). Auto-enabled on macOS hosts with `network_mode=FULL`. Fixes intermittent — often total — guest DNS failures on macOS while connected to a VPN, where stock libslirp forwards DNS to a single libresolv-picked resolver and ignores the system's scoped/split-DNS configuration.
- **quicksand-qemu:** The bundled macOS libslirp is rebuilt from source with a patch that redirects guest DNS to `$QUICKSAND_DNS_PROXY` (the host proxy above). Inert unless that variable is set; Linux and Windows wheels are unchanged.

### Fixed
- **quicksand-core:** Silenced dnslib's per-request/reply logging, which flooded host logs (even at DEBUG) once a guest did any DNS. Only error logging remains, routed to the `quicksand.dns_proxy` logger at DEBUG.

## [quicksand-core v0.11.14a0, quicksand-qemu v0.5.11a0] - 2026-06-04

Alpha release fixing macOS guest DNS failures under a VPN.

### Added
- **quicksand-core:** `SandboxConfig.host_dns_proxy` and a host-side DNS proxy (`quicksand_core.host.dns_proxy.HostDnsProxy`) that resolves guest DNS via the host OS resolver (`getaddrinfo`). Auto-enabled on macOS hosts with `network_mode=FULL`. Fixes intermittent — often total — guest DNS failures on macOS while connected to a VPN, where stock libslirp forwards DNS to a single libresolv-picked resolver and ignores the system's scoped/split-DNS configuration.
- **quicksand-qemu:** The bundled macOS libslirp is rebuilt from source with a patch that redirects guest DNS to `$QUICKSAND_DNS_PROXY` (the host proxy above). Inert unless that variable is set; Linux and Windows wheels are unchanged.

## [v0.11.14] - 2026-05-14

### Fixed
- **quicksand-core:** `auto_install_images` now trusts pip's exit code instead of additionally requiring `manifest.json` to appear in the images directory. v0.11.12's check happened to work for save-format wheels (`quicksand-cua`, `quicksand-agent`) but spuriously failed for base-image wheels like `quicksand-ubuntu`, which ship `qcow2`/`kernel`/`initrd` directly (no manifest). The contrib provider's own existing file checks decide whether the install delivered what was needed.
- **quick-sandbox:** Removes the `os.execv` workaround added in 0.11.13 — no longer needed. With the manifest check gone, the resolver chain walks cua → agent → ubuntu cleanly in a single in-process run. Three sequential pip installs, no restarts.

### Removed
- **quicksand-core:** `ImagesInstalled` exception class. Resolution doesn't need a "restart" signal now that auto-install behaves correctly.

## [v0.11.13] - 2026-05-14

### Fixed
- **quicksand-core / quick-sandbox:** Fresh `quicksand run` of a multi-layer image (e.g. `quicksand-cua` → `quicksand-agent` → `quicksand-ubuntu`) used to download all three fat wheels via `auto_install_images` and *still* fail with `Image not found` on the first invocation — pip wrote new wheels to disk but the parent Python process still held references to the pre-install (pure-stub) modules, their `IMAGES_DIR` paths, and the stale `entry_points()` lookup. `auto_install_images` now raises a new `ImagesInstalled` exception after a successful pip install, `ImageResolver._resolve_base_by_name` re-raises it past its broad `except`, and the CLI catches it at `main()` and `os.execv`s back into the same command. End-to-end, a cold install of an N-layer overlay still produces N pip downloads but interleaves them with N re-execs and the user only types the command once.

## [v0.11.12] - 2026-05-14

### Fixed
- **quick-sandbox:** Declare `packaging` as a runtime dependency. `quicksand.cli.install` imports `packaging.requirements.Requirement` (added in 0.11.11 to parse PEP 508 specifier strings) but `packaging` wasn't in the dependency list — fresh installs hit `ModuleNotFoundError: No module named 'packaging'` at import.

## [v0.11.11] - 2026-05-13

### Added
- **simple index:** every wheel attached to every per-package GitHub release is now exposed as a PEP 503 simple repository at `https://microsoft.github.io/quicksand/simple/`. A new `scripts/ci/build_simple_index.py` regenerates it inside the Pages deploy; a `workflow_run` trigger on the docs workflow refreshes it after each successful release. pip handles version + platform-wheel resolution end-to-end, removing the bespoke GitHub-API resolver previously baked into `quicksand install`.
- **quicksand-core:** sandbox memory validation — `Sandbox` checks requested memory against the host budget and warns/raises when overrun.

### Changed
- **quick-sandbox:** `quicksand install` rewritten to shell out to `pip install --index-url https://microsoft.github.io/quicksand/simple/ --extra-index-url https://pypi.org/simple/`. Requirements use standard PEP 508 syntax (`quicksand-qemu==0.5.9`, `ubuntu>=0.4,<0.5`) instead of the old `@version` shorthand; short aliases (`qemu`, `ubuntu`, `dev`, …) still work. Pip's resolver picks versions and platform wheels.
- **quicksand-core:** `auto_install_images` rewritten to re-install via pip against the simple index instead of fetching wheels directly from the GitHub API. Drops the embedded GitHub API client, the wheel unzipper, and the host-arch / host-OS substring helpers (~150 lines).

### Removed
- **quick-sandbox:** `quicksand install --arch` flag — pip now selects host wheels and the simple index obviates the previous cross-arch retag dance.
- **quick-sandbox:** `name@version` syntax in `quicksand install` — use PEP 508 specifiers (`name==version`) instead.
- **quicksand-core:** `arch` parameter on `auto_install_images` — no remaining callers.

### Released (no user-visible changes)
- **quicksand-agent, quicksand-alpine, quicksand-alpine-desktop, quicksand-base-scaffold, quicksand-cua, quicksand-image-tools, quicksand-overlay-scaffold, quicksand-qemu, quicksand-smb, quicksand-ubuntu, quicksand-ubuntu-desktop:** internal refactor — versions are now read via `importlib.metadata` instead of hardcoded constants.

## [v0.11.9] - 2026-05-07

### Fixed
- **quicksand-core:** Drain only auth writes that actually queued. The post-auth drain loop in `VirtioSerialAgentClient.connect` counted every loop iteration as a stale auth write, including iterations that hit `FileNotFoundError` on `open_unix_connection` and never wrote anything — so on macOS, where the host typically beats QEMU to the chardev socket and gets 1–2 spurious failures, the drain loop sat 2.0 s waiting for phantom replies on every healthy boot. Alpine boot benchmark p50: 2.474 s → 0.523 s.
- **quicksand-qemu:** Hard-fail Linux bundling when `patchelf` is missing or any NEEDED library is unresolved. quicksand-qemu 0.5.8 shipped on PyPI with no bundled shared libraries because `BinaryBundler.bundle_linux_libs` silently early-returned when `patchelf` was absent on the build runner; `verify` then passed because `LD_LIBRARY_PATH` fell through to `/etc/ld.so.cache`. Wheels broke on hosts (e.g. fresh WSL Ubuntu) without libnuma/liburing/libaio/libpixman/libslirp pre-installed.
- **quicksand-qemu:** Extend the same isolation verification to macOS and Windows — `otool -L` now requires every load command to be `@loader_path/...` or a system path, and Windows DLL loads are re-verified under a stripped PATH. Catches the silent-bundling failure mode on all three platforms.

### Released (no user-visible changes)
- **quick-sandbox, quicksand-agent, quicksand-alpine, quicksand-alpine-desktop, quicksand-base-scaffold, quicksand-build-tools, quicksand-cua, quicksand-image-tools, quicksand-overlay-scaffold, quicksand-ubuntu, quicksand-ubuntu-desktop:** version bumps only — needed to pick up updated dep pins.

## [v0.11.8] - 2026-05-06

### Fixed
- **quicksand-core:** Kill QEMU when the parent Python process dies (Ctrl+C, crash, `kill -9`, OOM). A tiny launcher between the parent and QEMU sees parent death via stdin EOF and tears the VM down, preventing leaked RAM and forwarded ports.

### Released (no user-visible changes)
- **quick-sandbox, quicksand-agent, quicksand-alpine, quicksand-alpine-desktop, quicksand-base-scaffold, quicksand-cua, quicksand-image-tools, quicksand-overlay-scaffold, quicksand-ubuntu, quicksand-ubuntu-desktop:** version bumps only — needed to pick up the `quicksand-core` dep pin update.

## [v0.11.7] - 2026-05-05

### Fixed
- **quicksand-core:** Demultiplex virtio-serial agent responses by request id — concurrent requests on the agent client no longer race for replies
- **quicksand-core:** Shell-quote host and guest paths in mount/umount commands — paths with spaces or special characters now mount correctly
- **quick-sandbox:** Fall back to legacy `quickand-` entry-point prefix when the canonical name is not found
- **build:** Use manylinux tags in retag targets so wheels publish with the correct compatibility tags
- **CI:** Restore the `build` poe task wiring that the previous release inadvertently broke

### Changed
- **quicksand-core:** `image` is now an explicit required keyword on `Sandbox.__init__`; the `image` field was removed from `SandboxConfigParams` so subclasses can declare their own default. Runtime behavior is unchanged — `image` was effectively required already — but `ty 0.0.34` now enforces it statically.
- **contrib / dev subclasses:** `UbuntuSandbox`, `UbuntuDesktopSandbox`, `AlpineSandbox`, `AlpineDesktopSandbox`, `AgentSandbox`, `CuaSandbox`, `QuicksandBaseScaffoldSandbox`, and `QuicksandOverlayScaffoldSandbox` all expose `image` as an explicit keyword argument with a class-specific default instead of injecting it via `**kwargs`. Existing call sites continue to work unchanged.

### Released (no user-visible changes)
- **quicksand-build-tools, quicksand-image-tools, quicksand-qemu, quicksand-smb:** version bumps only — needed to pick up the `quicksand-core` dep pin update.

## [v0.11.5] - 2026-04-30

### Added
- **quicksand-core:** Auto-install images from GitHub releases when `QUICKSAND_AUTO_INSTALL=1` is set — downloads the fat wheel and extracts images directly into site-packages
- **quicksand-image-tools:** `QUICKSAND_PURE_WHEEL=1` env var to build pure `py3-none-any` wheels without images
- **uvr_hooks:** Build pure wheels during `post_build` and filter by size before PyPI publish (>100MB → pure wheel, ≤100MB → fat wheel)

### Changed
- **quick-sandbox:** `quicksand install` now uses the public GitHub REST API — no `gh` CLI or authentication required
- **contrib packages:** Error messages when images are missing now direct users to `quicksand install`
- **README:** Clone URLs updated from SSH to HTTPS

### Fixed
- **quicksand-qemu:** Windows installer now uses a temp directory to avoid requiring admin privileges

## [v0.10.3] - 2026-04-21

### Changed
- **CI:** Switched from self-hosted runners to GitHub-hosted runners (ubuntu-latest, macos-latest, windows-latest)
- **CI:** Added `environment: release` protection to all release workflow jobs
- Removed ad-hoc test scripts

## [v0.10.2] - 2026-04-15

### Fixed
- **quicksand:** `quicksand install` now handles Windows ARM64 with emulated (x86_64) Python — downloads both arch variants, retags image wheels for pip compatibility
- **quicksand-core:** QEMU runtime resolution distinguishes "not installed" from "wrong architecture installed" with actionable error messages
- **quicksand-core:** Added `_is_emulated()` detection for platform emulation (Windows ARM64 x86_64 Python)
- **quicksand-ubuntu/alpine:** Image-not-found errors now detect emulation and guide users to `quicksand install`
- **quicksand-alpine:** README now correctly references Alpine 3.23 (was 3.21)

### Removed
- **uvr_hooks:** Removed fat QEMU wheel merge from release pipeline — slim per-arch wheels are now published separately

## [v0.10.1] - 2026-04-13

### Added
- **quicksand-qemu:** Windows ARM64 support — detects ARM64 Windows and uses the dedicated Stefan Weil ARM installer (`qemu-arm-setup-20260401.exe`)
- **quicksand-qemu:** Added `[self-hosted, windows, arm64]` build runner
- **quicksand-qemu:** ARM64 wheels now include `win_arm64` platform tag

### Fixed
- **quicksand-core:** Reverted `quicksand-qemu` from required to optional dependency — the hard dependency broke git-based installs because `quicksand-build-tools` is not published to PyPI
- **quicksand:** Restored `qemu` optional extra (`pip install quick-sandbox[qemu]`)

## [v0.10.0] - 2026-04-13

### Changed
- **quicksand-core:** `quicksand-qemu` is now a required dependency instead of optional. This ensures QEMU binaries are always available and fixes build cascade issues where rebuilding `quicksand-qemu` didn't trigger rebuilds of packages that depend on it transitively through `quicksand-core`.
- **quicksand:** Removed `qemu` optional extra (now redundant — `quicksand-core` always includes it).

## [v0.9.6] - 2026-04-08

### Added
- **quicksand-qemu:** Build hook auto-installs QEMU when not on PATH (Homebrew on macOS, apt/dnf on Linux, Stefan Weil installer on Windows)
- **quicksand-qemu:** SOURCES.md generated at build time with upstream source URLs for every bundled GPL/LGPL component
- **quicksand-qemu:** CI license verification validates SOURCES.md presence and content in built wheels

### Changed
- QEMU installation moved from CI workflow steps into the build hook for self-contained builds
- Test install step uses dynamic per-VM commands from the release plan

## [v0.9.5] - 2026-04-08

### Fixed
- **quicksand-core:** Drain stale auth responses from virtio-serial socket buffer after connect retries. Fixes `ExecuteResponseResult.__init__() got an unexpected keyword argument 'authenticated'` on slow-booting VMs (TCG emulation, no KVM).
- **quicksand-core:** Validate request/response ID correlation in `send_request` and `send_stream_request`. Mismatched IDs now return a clear error instead of silently returning the wrong result.

## [v0.9.4] - 2026-04-01

### Changed
- **quicksand-cua:** Reduced overlay image size from ~604 MB to ~445 MB by removing unused Playwright headless shell, Vulkan GPU drivers, and system Node.js

### Fixed
- **quicksand-core:** Virtio-serial agent client now keeps connection open across auth retries — disconnecting caused QEMU to stop accepting new chardev connections
- **quicksand-core:** Pin httpx<1.0 to prevent breaking API change
- **quicksand-core:** Fix `MountSpec` → `Mount` in README exports
- ARM64 image wheels built on macOS are now retagged for Linux via uvr post_build hook
- **quicksand-alpine, quicksand-ubuntu:** Restore editable install guard in build hooks
- **quicksand-alpine-desktop, quicksand-ubuntu-desktop:** Break up large package install commands to avoid build timeouts

## [v0.9.3] - 2026-03-30

### Added
- **quicksand-cua:** noVNC web client (port 6080), websockify, socat, and rsync in the overlay image

### Fixed
- `quicksand run -p HOST:GUEST` port forward parsing now works correctly

## [v0.9.2] - 2026-03-29

### Added
- `quicksand clean` CLI command to remove local `.quicksand/` and optionally global `~/.quicksand/` data directories

## [v0.9.0] - 2026-03-26

### Added
- Virtio-serial guest agent transport — 25x boot speedup (Alpine p50: 11.5s → 0.45s)
- `Sandbox.qemu_command` property to inspect the QEMU command line
- `Sandbox.boot_timing` property with phase-level profiling (kernel, init, agent breakdown)
- `BootTiming` dataclass with `__str__` for human-readable boot phase display
- `quicksand benchmark` CLI command with percentile stats, progress bar, and `--json` output
- `quicksand uninstall` CLI command to remove installed extras
- `-v`/`--mount` option on benchmark command for measuring boot with mounts

### Changed
- Guest images now use static IP (10.0.2.15/24) instead of DHCP — eliminates ~8s dhcpcd overhead
- Alpine: enabled `rc_parallel="YES"` for parallel OpenRC service startup
- Alpine: guest agent moved to `boot` runlevel (from `default`)
- Ubuntu: guest agent moved to `After=sysinit.target` (from `After=basic.target`)
- Rust guest agent supports dual transport: virtio-serial first, HTTP fallback

## [v0.7.1] - 2026-03-24

### Changed
- `quicksand-alpine-desktop` and `quicksand-ubuntu-desktop` converted from standalone base images to overlay images built on top of their respective base packages
- Desktop image wheels are significantly smaller (Alpine: 359MB → 286MB, Ubuntu: 575MB → 254MB) since they only contain the overlay delta
- Desktop packages now depend on `quicksand-alpine` / `quicksand-ubuntu` respectively
- Docker is no longer required to build desktop image packages

### Removed
- Dockerfiles for desktop image packages (build now uses overlay mechanism)

## [v0.7.0] - 2026-03-24

### Changed
- **Breaking:** `ResolvedImage.base` and `ResolvedImage.overlays` replaced with unified `chain: list[Path]` — `chain[0]` is the root base qcow2, `chain[1:]` are overlay layers in bottom-to-top order
- **Breaking:** Save format bumped to v6 — only session-local overlays are stored; installed package overlays are resolved by name at load time
- `ImageProvider` protocol now requires an `images_dir: Path` attribute
- `qemu-img convert -c` preserves backing file references (`-B`) instead of flattening the full chain

### Added
- `quicksand-cua` overlay package (first release)
- `_verify_overlay_from_package()` validates that non-session overlays belong to installed packages at save time

## [v0.6.1] - 2026-03-24

### Added
- `SandboxConfig.arch` parameter for cross-architecture VM builds via TCG emulation
- `quicksand run --arch` flag for cross-arch boot from the CLI
- `quicksand install --arch` flag to download cross-platform wheels
- `quicksand run IMAGE` — image is now a required positional argument (was `-b/--base`)
- Overlay build phase in release pipeline (`build-overlay` job, runs after base images)
- `--reuse-base-build` and `--reuse-overlay-build` flags for independent build reuse
- `quicksand-base-scaffold` package for scaffolding new base image packages
- `quicksand-overlay-scaffold --base` flag to choose which base image to overlay on

### Changed
- Release pipeline `build` job renamed to `build-base` for clarity
- `quicksand install` removed legacy save-download path — all names are package installs
- Scaffold packages output to fixed directories (`packages/` for base, `packages/contrib/` for overlay)
- Workflow conditions use `fromJSON` null checks instead of `contains` string matching

### Fixed
- Release artifacts from multiple runs now merge correctly (tri-source downloads)
- KVM setup is best-effort in overlay builds (falls back to TCG gracefully)
- `_to_title` no longer uppercases short words; avoids `SandboxSandbox` in scaffold output

## [v0.6.0] - 2026-03-23

### Changed
- **Breaking:** `SandboxConfig.image` is now `str` only (was `str | Path | ImagePaths`)
- **Breaking:** `save()` returns `SaveManifest` instead of `SaveInfo`
- **Breaking:** Removed `load` parameter from `Sandbox.__init__()` — use `SandboxConfig(image="save-name")` instead
- **Breaking:** Save format bumped to v5 (directory-based, no tar support)
- **Breaking:** Removed legacy `quicksand.bases` entry point group — only `quicksand.images` is supported
- `ImageProvider` is now a `typing.Protocol` instead of an abstract class
- Sandbox internal state uses flat fields instead of wrapper dataclasses
- `build_qemu_command()` takes individual path arguments instead of `ImagePaths`/`DiskPaths`

### Removed
- `SavedConfig`, `SaveInfo`, `ImagePaths`, `DiskPaths`, `_BootState`, `_VMConfig`, `SandboxSnapshot` types
- `_WorkspaceOptions`, `_QuicksandGuestAgentState`, `_QMPState`, `_VNCState` state wrappers
- `SavedConfig.from_sandbox_config()` and `SavedConfig.resolve()` methods
- `get_image_path()` and `get_image_artifacts()` legacy functions from image packages
- `sandbox/_state.py` module
- Legacy tar-based save format support (v3/v4 manifests)

### Fixed
- `SandboxConfig` is now truly frozen — never mutated after construction
- Config mutation bug where `config.accel` was overwritten during cross-arch save loading
- Hardcoded `quicksand_version: "0.1.0"` in save manifests

## [v0.5.0] - 2026-03-20

### Changed
- **Breaking**: Entire Sandbox public API is now async/await
  - `Sandbox` uses `async with` (`__aenter__`/`__aexit__`) and `await start()`/`stop()`
  - All mixins are async: `execute`, `save`, `checkpoint`, `revert`, `mount`, `unmount`, `type_text`, `press_key`, `mouse_move`, `mouse_click`, `screenshot`, etc.
  - `QMPClient` uses asyncio streams instead of blocking sockets
  - `QuicksandGuestAgentClient` uses `httpx.AsyncClient`
  - Examples updated with `asyncio.run()` wrappers
  - Tests updated to pytest-asyncio + AsyncMock

## [v0.3.3] - 2026-03-18

### Added
- `python -m quicksand` entrypoint (equivalent to `quicksand` CLI)

### Fixed
- Bumped GitHub Actions to latest versions (Node.js 24 support)

## [v0.3.2] - 2026-03-17

### Fixed
- `quicksand install` failing to resolve third-party dependencies (httpx) due to `--no-index` flag blocking PyPI access

## [v0.3.0] - 2026-03-17

### Added
- CIFS hot-mount API: `sb.mount()` / `sb.unmount()` with `MountHandle`
- `quicksand-smb` package: pure-Python SMB3 server spawned via QEMU guestfwd (no TCP port, no Samba, zero dependencies)
- `NetworkMode.MOUNTS_ONLY` — mounts without internet access via guestfwd tunnels
- `NetworkMode` enum now has three modes: `NONE`, `MOUNTS_ONLY` (default), `FULL`
- QEMU block layer flush before snapshot pivot to prevent data loss on large writes
- Path traversal protection in SMB server (symlink + `..` escape checks)
- `examples/mounts.py` demonstrating boot-time, dynamic, and readonly mount patterns

### Changed
- Replaced `quicksand-smbd` (bundled Samba binary, 50MB+) with `quicksand-smb` (pure Python, ~2K LOC)
- Default network mode is now `MOUNTS_ONLY` (was `HOST_ONLY`)
- Mounts use CIFS over guestfwd in all network modes (no TCP port opened on host)

### Removed
- `quicksand-smbd` package (replaced by `quicksand-smb`)
- 9p as default mount protocol (replaced by CIFS; 9p remains available via `type="9p"`)

### Fixed
- macOS SIP `PermissionError` when copying binaries
- `NetworkMode` enum definition to properly support three modes

## [v0.2.3] - 2026-03-12

### Added
- `quicksand-ubuntu-desktop` package with full Ubuntu 24.04 desktop sandbox support
- `quicksand-alpine-desktop` package
- `Key` enum for keyboard input
- Image install CLI (`quicksand images install <name>`)
- `query_display_size()` API for display introspection
- Double-click support in input API
- Overlay chain support in core snapshot/checkpoint system

### Changed
- Refactored core to use `NetworkMode` enum, overlay chains, and display/input subsystem
- Updated Alpine and Ubuntu base packages for `NetworkMode` API
- Renamed `quicksand-agent` to `quicksand-guest-agent`
- Updated guest agent and dev tools for new core API
- Improved desktop images with browser support, software cursor, and DNS fixes

### Fixed
- Checkpoint integration tests for overlay chain format
- Typecheck issues with `overlay_chain` in `SandboxSnapshot`
- CI version bump to push from latest main instead of tag HEAD

## [v0.2.2] - 2026-02-27

### Changed
- Renamed `quicksand-agent` to `quicksand-guest-agent`; added package init scaffold

### Fixed
- Integration test compatibility with renamed package

## [v0.2.1] - 2026-02-26

### Changed
- Refactored core internals
- `install` command now supports multi-argument package installation

## [v0.2.0] - 2026-02-26

### Added
- Streaming `execute()` API for real-time command output
- README install instructions using `quicksand` CLI installer

### Changed
- Refactored core internals; removed `write_file`/`read_file` in favor of `execute()`
- Updated integration tests to use `execute()` API

### Fixed
- Missing `readline` import error on Windows
- Binary file tests to use POSIX-compatible tools (`od` instead of `xxd`)

## [v0.1.27] - 2026-02-24

### Fixed
- Mount hangs when `restrict_network=True`

## [v0.1.26] - 2026-02-24

### Fixed
- DNS resolution in Ubuntu sandbox (enabled `systemd-resolved`)
- Reverted DNS changes that broke mount tests

## [v0.1.25] - 2026-02-24

### Changed
- QEMU bundling is now optional

## [v0.1.24] - 2026-02-24

### Added
- CLI to `quicksand` package
- `quicksand-qemu` CI build jobs

## [v0.1.23] - 2026-02-23

### Added
- Rust guest agent, replacing the Python agent for smaller images and faster startup
- `curl` added to Alpine image for network tests

## [v0.1.22] - 2026-02-20

### Fixed
- microvm + Ubuntu compatibility: match `eth*` interfaces in `systemd-networkd`

## [v0.1.21] - 2026-02-20

### Changed
- Disabled microvm temporarily due to Ubuntu compatibility issues

## [v0.1.20] - 2026-02-20

### Fixed
- microvm networking by using explicit `-netdev`/`-device` QEMU args

## [v0.1.19] - 2026-02-20

### Added
- GPL license files for QEMU binary distribution (Section 3(c) compliance)
- QEMU version tracking

### Removed
- Redundant `bundle_qemu.py` script (inlined into `hatch_build.py`)

## [v0.1.18] - 2026-02-20

### Added
- microvm support: bundle `bios-microvm.bin` for ~4x faster boot on Linux x86_64
- QEMU performance optimizations

### Fixed
- microvm `bios-microvm.bin` existence check before enabling
- `_build_mount_args` signature change in tests

## [v0.1.16] - 2026-02-19

### Added
- Serial console output for boot debugging

### Changed
- Renamed `install.py` to `installer.py`

### Fixed
- Docker build: remove `/etc/resolv.conf` before symlinking
- Ubuntu DNS by enabling `systemd-resolved`
- Installer tests

## [v0.1.15] - 2026-02-17

### Added
- SMB-based mounting for Windows hosts, replacing `FileSyncAgent`

### Fixed
- Windows SMB mount (standard port 445, explicit CIFS options)
- Build hooks importing from package being built
- Checkpoint tests with mounts on Windows

## [v0.1.14] - 2026-02-15

### Changed
- Use pyproject entry points for optional package discovery

## [v0.1.13] - 2026-02-14

### Changed
- Refactored host module naming: `Platform` enum renamed to `OS`; merged runtime module

## [v0.1.12] - 2026-02-12

### Added
- `ARCHITECTURE.md` documenting codebase structure and QEMU glossary
- Comprehensive tests for `quicksand-image-tools` CLI
- Per-package tags with bundled releases
- Python-based wheel merge script (`merge_wheels.py`)

### Changed
- CI release flow: single tag with incremental builds
- Separated build tasks for core and image packages

### Removed
- Committed `agent.py` from `quicksand-alpine` (now generated)

## [v0.1.11] - 2026-02-12

### Changed
- Refactored `sandbox.py` into modular VM components
- Refactored platform config to subclass-based architecture

### Fixed
- `filesync` import error on Windows guest

## [v0.1.10] - 2026-02-11

### Changed
- Redesigned `image_wrapper` to properly subclass `Sandbox`

## [v0.1.9] - 2026-02-11

### Changed
- Optimized QEMU boot time

## [v0.1.8] - 2026-02-11

### Added
- `install.py` helper script for GitHub releases with download progress bars
- Interactive `test` subcommand with `--mount`, `--network`, and sandbox type options
- DNS resolution and curl HTTPS integration tests
- Cross-platform CI: unit tests on Linux, macOS, and Windows
- Matrix test-installer workflow across OS and image type

### Fixed
- Platform matching in `install.py` for wheel selection
- Progress bar Unicode error on Windows
- Network integration tests

## [v0.1.7] - 2026-02-11

### Changed
- Switched to tag-based releases
- Consolidated CI into single workflow (check, build, test)

## [v0.1.6] - 2026-02-11

### Changed
- Redesigned CI workflows: separate check/build/test stages with proper release flow
- Cross-workflow artifact handling via `gh run download`

### Removed
- Debug KVM ARM64 workflow

## [v0.1.5] - 2026-02-11

### Changed
- Split CI into separate workflows

## [v0.1.4] - 2026-02-11

### Added
- `sync_file()` API for explicit file sync
- Bidirectional filesync with `use_filesync` config option
- Standalone release workflow
- WHPX kernel arg (`noapic`) for Windows

### Fixed
- Windows filesync: path handling, port initialization, atomic rename, bidirectional sync
- Filesync initial sync race condition
- WHPX kernel panic by correcting QEMU arg order

## [v0.1.3] - 2026-02-10

### Fixed
- CI: removed `continue-on-error` from build and test jobs

## [v0.1.2] - 2026-02-10

### Changed
- CI workflow now triggers on version tags

## [v0.1.1] - 2026-02-10

### Added
- Initial release of quicksand: pip-installable Linux sandboxes powered by QEMU
- Core sandbox API with `Sandbox` and `UbuntuSandbox` classes
- Monorepo packages: `quicksand-core`, `quicksand-ubuntu`, `quicksand-alpine`, `quicksand-qemu`
- QEMU binary bundling for macOS, Linux, and Windows
- Direct kernel boot with virtio networking and 9p mounts
- FastAPI-based HTTP guest agent
- P2P file sync for Windows hosts (virtio-9p alternative)
- Docker-based VM image building
- CI/CD pipeline with per-platform wheel builds and integration tests
- MIT License
