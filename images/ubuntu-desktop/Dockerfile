# Quicksand Ubuntu Desktop Pristine Image
#
# Ubuntu 24.04 rootfs with X.org, Xfce4, and Firefox ESR. Booted with
# quicksand-kernel; /etc/quicksand/boot loads GPU/input modules and starts
# udev, dbus, Xorg, and Xfce4 at VM boot.

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping \
        sudo curl ca-certificates \
        udev \
        xserver-xorg-core xserver-xorg-video-modesetting xserver-xorg-input-libinput xauth x11-utils \
        xfce4-session xfce4-panel xfce4-terminal xfce4-settings \
        xfwm4 xfdesktop4 thunar \
        dbus dbus-x11 libgl1-mesa-dri fonts-dejavu-core \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20260816ubuntu0.24.04.1 \
    && install -d -m 0755 /etc/apt/keyrings \
    && curl -fsSL https://packages.mozilla.org/apt/repo-signing-key.gpg \
        -o /etc/apt/keyrings/packages.mozilla.org.asc \
    && chmod 0644 /etc/apt/keyrings/packages.mozilla.org.asc \
    && printf '%s\n' \
        'Types: deb' \
        'URIs: https://packages.mozilla.org/apt' \
        'Suites: mozilla' \
        'Components: main' \
        'Signed-By: /etc/apt/keyrings/packages.mozilla.org.asc 35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3' \
        > /etc/apt/sources.list.d/mozilla.sources \
    && printf '%s\n' \
        'Package: firefox*' \
        'Pin: origin packages.mozilla.org' \
        'Pin-Priority: 1000' \
        > /etc/apt/preferences.d/mozilla-firefox \
    && apt-get update --error-on=any \
    && apt-get install -y --no-install-recommends firefox-esr \
    && useradd -m -s /bin/bash -G sudo,video,input quicksand \
    && echo "quicksand ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/quicksand \
    && chmod 440 /etc/sudoers.d/quicksand \
    && echo 'LIBGL_ALWAYS_SOFTWARE=1' >> /etc/environment \
    && mkdir -p /etc/udev/rules.d /etc/X11 /home/quicksand/.config/xfce4/xfconf/xfce-perchannel-xml \
    && printf '%s\n' \
        'SUBSYSTEM=="input", KERNEL=="event*", ENV{ID_INPUT}="1"' \
        'SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="QEMU Virtio Keyboard", ENV{ID_INPUT_KEYBOARD}="1", ENV{ID_INPUT_KEY}="1"' \
        'SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="QEMU*Tablet*", ENV{ID_INPUT_MOUSE}="1"' \
        'SUBSYSTEM=="input", KERNEL=="event*", TAG+="seat"' \
        > /etc/udev/rules.d/90-quicksand-input.rules \
    && chown -R quicksand:quicksand /home/quicksand/.config \
    && rm -f /etc/machine-id /var/lib/dbus/machine-id \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/*

# Staged at build time by scripts/ci/build_oci_image.py via browser_trust (not checked into images/).
COPY quicksand-ca-distrust.cfg /usr/lib/firefox-esr/quicksand-ca-distrust.cfg
COPY quicksand-ca-distrust.js /usr/lib/firefox-esr/defaults/pref/quicksand-ca-distrust.js
COPY xorg.conf /etc/X11/xorg.conf
COPY boot /etc/quicksand/boot
RUN chmod 0644 /usr/lib/firefox-esr/quicksand-ca-distrust.cfg \
        /usr/lib/firefox-esr/defaults/pref/quicksand-ca-distrust.js \
        /etc/X11/xorg.conf \
    && chmod 0755 /etc/quicksand/boot \
    && sha256sum /etc/quicksand/boot > /etc/quicksand/desktop-readiness

ENV LIBGL_ALWAYS_SOFTWARE=1 \
    DISPLAY=:0 \
    XAUTHORITY=/home/quicksand/.Xauthority

LABEL io.quicksand.min-disk-size-mb="5120"
