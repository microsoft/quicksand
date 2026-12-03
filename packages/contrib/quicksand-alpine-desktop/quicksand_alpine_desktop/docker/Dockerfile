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
        e2fsprogs-extra \
        xorg-server xf86-video-modesetting xf86-input-libinput \
        xfce4-session xfce4-panel xfce4-terminal xfce4-settings \
        xfwm4 xfdesktop thunar xfce4-appfinder \
        dbus dbus-x11 \
        mesa-dri-gallium chromium font-dejavu eudev bash \
    && adduser -D -s /bin/bash quicksand \
    && addgroup quicksand video || true \
    && addgroup quicksand input || true \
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
    && cat <<'X1' > /home/quicksand/.config/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="use_compositing" type="bool" value="false"/>
    <property name="vblank_mode" type="string" value="off"/>
  </property>
</channel>
X1
    && cat <<'X2' > /home/quicksand/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-screensaver" version="1.0">
  <property name="saver" type="empty">
    <property name="enabled" type="bool" value="false"/>
  </property>
  <property name="lock" type="empty">
    <property name="enabled" type="bool" value="false"/>
  </property>
</channel>
X2
    && cat <<'X3' > /home/quicksand/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-power-manager.xml
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-power-manager" version="1.0">
  <property name="xfce4-power-manager" type="empty">
    <property name="dpms-enabled" type="bool" value="false"/>
    <property name="blank-on-ac" type="int" value="0"/>
  </property>
</channel>
X3
    && chown -R quicksand:quicksand /home/quicksand/.config \
    && rm -rf /var/cache/apk/* /tmp/*

COPY quicksand-ca-distrust.json /etc/chromium/policies/managed/quicksand-ca-distrust.json
COPY xorg.conf /etc/X11/xorg.conf
COPY boot /etc/quicksand/boot
RUN chmod 0644 /etc/chromium/policies/managed/quicksand-ca-distrust.json /etc/X11/xorg.conf \
    && chmod 0755 /etc/quicksand/boot

ENV LIBGL_ALWAYS_SOFTWARE=1 \
    DISPLAY=:0
