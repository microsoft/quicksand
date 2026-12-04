# Quicksand Alpine Desktop Pristine Image
#
# Alpine Linux 3.23 rootfs with X.org, Xfce4, and Chromium. Booted with
# quicksand-kernel; /etc/quicksand/boot loads GPU/input modules and starts
# udev, dbus, Xorg, and Xfce4 at VM boot.

FROM alpine:3.23

RUN apk add --no-cache \
        curl \
        'ca-certificates>=20261020-r0' \
        sudo \
        xorg-server xf86-video-modesetting xf86-input-libinput xauth xprop \
        xfce4-session xfce4-panel xfce4-terminal xfce4-settings \
        xfwm4 xfdesktop thunar xfce4-appfinder \
        dbus dbus-x11 \
        mesa-dri-gallium chromium font-dejavu eudev bash \
    && adduser -D -s /bin/bash quicksand \
    && addgroup quicksand video \
    && addgroup quicksand input \
    && echo "quicksand ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/quicksand \
    && chmod 440 /etc/sudoers.d/quicksand \
    && printf 'export LIBGL_ALWAYS_SOFTWARE=1\n' > /etc/profile.d/quicksand-mesa.sh \
    && mkdir -p /etc/udev/rules.d /etc/X11 /home/quicksand/.config/xfce4/xfconf/xfce-perchannel-xml \
    && printf '%s\n' \
        'SUBSYSTEM=="input", KERNEL=="event*", ENV{ID_INPUT}="1"' \
        'SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="QEMU Virtio Keyboard", ENV{ID_INPUT_KEYBOARD}="1", ENV{ID_INPUT_KEY}="1"' \
        'SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="QEMU*Tablet*", ENV{ID_INPUT_MOUSE}="1"' \
        'SUBSYSTEM=="input", KERNEL=="event*", TAG+="seat"' \
        > /etc/udev/rules.d/90-quicksand-input.rules \
    && rm -rf /var/cache/apk/* /tmp/* /etc/machine-id /var/lib/dbus/machine-id

COPY xfwm4.xml xfce4-screensaver.xml xfce4-power-manager.xml /home/quicksand/.config/xfce4/xfconf/xfce-perchannel-xml/
# Staged at build time by scripts/ci/build_oci_image.py via browser_trust (not checked into images/).
COPY quicksand-ca-distrust.json /etc/chromium/policies/managed/quicksand-ca-distrust.json
COPY xorg.conf /etc/X11/xorg.conf
COPY boot /etc/quicksand/boot
RUN chown -R quicksand:quicksand /home/quicksand/.config \
    && chmod 0644 /etc/chromium/policies/managed/quicksand-ca-distrust.json /etc/X11/xorg.conf \
    && chmod 0755 /etc/quicksand/boot \
    && sha256sum /etc/quicksand/boot > /etc/quicksand/desktop-readiness

ENV LIBGL_ALWAYS_SOFTWARE=1 \
    DISPLAY=:0 \
    XAUTHORITY=/home/quicksand/.Xauthority

LABEL io.quicksand.min-disk-size-mb="5120"
