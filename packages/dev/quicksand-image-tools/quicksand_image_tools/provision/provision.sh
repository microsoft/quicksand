#!/bin/sh
# Quicksand guest provisioning.
#
# Runs as root inside `docker build` to turn an arbitrary Linux image into a
# bootable quicksand guest. It installs a kernel and an init system, configures
# networking for QEMU user-mode networking (10.0.2.0/24), creates the
# `quicksand` user with passwordless sudo, and registers the guest agent as a
# boot service. The agent binary itself is copied in by the generated
# Dockerfile after this script runs.
#
# Supported package managers: apk (Alpine) and apt-get (Debian, Ubuntu, and
# derivatives). The steps mirror the Dockerfiles of the quicksand-alpine and
# quicksand-ubuntu base images and are idempotent, so running this on an image
# that is already a quicksand base is harmless.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)

ID=unknown
ID_LIKE=
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
fi

ensure_line() {
    # ensure_line FILE LINE — append LINE to FILE unless it is already present.
    if ! grep -qxF -- "$2" "$1" 2>/dev/null; then
        echo "$2" >> "$1"
    fi
}

install_common_files() {
    install -m 440 "$HERE/quicksand-sudoers" /etc/sudoers.d/quicksand
    for m in 9p 9pnet 9pnet_virtio; do
        ensure_line /etc/modules "$m"
    done
    cp "$HERE/hostname" /etc/hostname
    # Docker bind-mounts /etc/resolv.conf during the build, so the real file
    # is written at boot from this stable copy.
    cp "$HERE/resolv.conf" /etc/resolv.conf.quicksand
}

provision_alpine() {
    echo "quicksand: provisioning Alpine guest"
    apk add --no-cache \
        linux-virt \
        openrc \
        busybox-openrc \
        dhcpcd \
        curl \
        ca-certificates \
        sudo \
        e2fsprogs-extra \
        cloud-utils-growpart

    id quicksand >/dev/null 2>&1 || adduser -D -s /bin/sh quicksand
    install_common_files

    mkdir -p /etc/network
    cp "$HERE/interfaces" /etc/network/interfaces

    rc-update add devfs sysinit
    rc-update add dmesg sysinit
    rc-update add mdev sysinit || true
    rc-update add hwclock boot
    rc-update add modules boot
    rc-update add sysctl boot
    rc-update add hostname boot
    rc-update add bootmisc boot
    rc-update add networking boot
    rc-update add syslog boot || true
    rc-update add mount-ro shutdown
    rc-update add killprocs shutdown
    rc-update add savecache shutdown

    sed -i 's/^#rc_sys=.*/rc_sys="lxc"/' /etc/rc.conf
    sed -i 's/^#rc_controller_cgroups=.*/rc_controller_cgroups="NO"/' /etc/rc.conf
    sed -i 's/^#rc_parallel=.*/rc_parallel="YES"/' /etc/rc.conf

    printf '#!/sbin/openrc-run\ncommand="/bin/cp"\ncommand_args="/etc/resolv.conf.quicksand /etc/resolv.conf"\n' \
        > /etc/init.d/setup-dns
    chmod +x /etc/init.d/setup-dns
    rc-update add setup-dns sysinit

    cat > /etc/init.d/quicksand-guest-agent <<'EOF'
#!/sbin/openrc-run
command="/usr/local/bin/quicksand-guest-agent"
command_background="yes"
pidfile="/run/quicksand-guest-agent.pid"
output_log="/var/log/quicksand-guest-agent.log"
error_log="/var/log/quicksand-guest-agent.log"
EOF
    chmod +x /etc/init.d/quicksand-guest-agent
    rc-update add quicksand-guest-agent boot
}

provision_debian() {
    echo "quicksand: provisioning Debian-family guest (ID=$ID)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update

    case " $ID $ID_LIKE " in
        *ubuntu*)
            apt-get install -y --no-install-recommends linux-image-virtual
            KVER=$(ls /lib/modules | sort -V | tail -n 1)
            apt-get install -y --no-install-recommends "linux-modules-extra-$KVER"
            ;;
        *)
            apt-get install -y --no-install-recommends "linux-image-$(dpkg --print-architecture)"
            ;;
    esac

    # Build the initramfs explicitly; kernel postinst hooks do not always run
    # inside a Docker build.
    KVER=$(ls /lib/modules | sort -V | tail -n 1)
    apt-get install -y --no-install-recommends initramfs-tools
    if [ -e "/boot/initrd.img-$KVER" ]; then
        update-initramfs -u -k "$KVER"
    else
        update-initramfs -c -k "$KVER"
    fi

    apt-get install -y --no-install-recommends \
        systemd systemd-sysv \
        iproute2 iputils-ping \
        sudo curl ca-certificates \
        cifs-utils cloud-guest-utils e2fsprogs
    apt-get clean
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

    id quicksand >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo quicksand
    install_common_files

    mkdir -p /etc/systemd/network
    cp "$HERE/80-dhcp.network" /etc/systemd/network/80-dhcp.network
    systemctl enable systemd-networkd

    # systemd-resolved can stall boot without network access, so DNS is a
    # static resolv.conf pointing at the slirp resolver instead.
    systemctl set-default multi-user.target
    systemctl disable systemd-resolved || true
    systemctl mask systemd-resolved.service || true
    systemctl mask NetworkManager-wait-online.service || true

    cp "$HERE/tmpfiles-resolv.conf" /etc/tmpfiles.d/resolv.conf
    # /etc/hosts is bind-mounted during the build too, and sudo needs the
    # hostname to resolve.
    cp "$HERE/hosts" /etc/hosts.quicksand
    cp "$HERE/tmpfiles-hosts.conf" /etc/tmpfiles.d/hosts.conf

    cp "$HERE/quicksand-guest-agent.service" /etc/systemd/system/quicksand-guest-agent.service
    systemctl enable quicksand-guest-agent
}

if command -v apk >/dev/null 2>&1; then
    provision_alpine
elif command -v apt-get >/dev/null 2>&1; then
    provision_debian
else
    cat >&2 <<EOF
quicksand: cannot provision this image (ID=$ID): no supported package manager found.
Supported: Alpine (apk) and Debian/Ubuntu (apt-get).
For other distributions, write a Dockerfile that installs a kernel, an init
system, and the quicksand guest agent service, then build it with:
  quicksand-image-tools build-image <Dockerfile> -o <output.qcow2>
EOF
    exit 1
fi

if [ ! -e /sbin/init ]; then
    echo "quicksand: ERROR: /sbin/init not found after provisioning" >&2
    exit 1
fi
echo "quicksand: provisioning complete"
