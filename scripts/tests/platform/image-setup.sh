#!/bin/sh
# Runs once while the test image is built (Dockerfile): systemd as PID 1 plus the few tools the scenarios use.
# Only what a fresh cloud/VPS image would have anyway (systemd, procps, iproute, curl, sudo, tar) plus jq and
# lftp for the scenarios: everything else must come from install.sh, or the test proves nothing.
set -eu
FAMILY=$1

case "$FAMILY" in
debian)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus procps iproute2 curl ca-certificates \
        sudo jq lftp tar gzip xz-utils less >/dev/null
    # the official Debian/Ubuntu images block service starts from package scripts (exit 101): a real server
    # does not, and install.sh has its own policy-rc.d handling that must be tested as on a server
    rm -f /usr/sbin/policy-rc.d
    apt-get clean
    rm -rf /var/lib/apt/lists/*
    ;;
rhel)
    # EL9/10 images ship curl-minimal (no smtp/imap): the scenarios need the full curl
    dnf -y -q install --allowerasing systemd procps-ng iproute curl sudo tar gzip xz findutils hostname which \
        jq >/dev/null
    dnf -y -q install lftp >/dev/null 2>&1 || echo "image-setup: lftp not available here (curl is used for FTP)"
    dnf clean all >/dev/null
    ;;
arch)
    # the archlinux image has no keyring: create the local master key and trust the Arch packagers
    pacman-key --init >/dev/null 2>&1
    pacman-key --populate archlinux >/dev/null 2>&1
    pacman -Sy --noconfirm --needed archlinux-keyring >/dev/null
    # full upgrade first: partial upgrades are unsupported on Arch
    pacman -Su --noconfirm >/dev/null
    pacman -S --noconfirm --needed systemd systemd-sysvcompat procps-ng iproute2 curl sudo jq lftp tar gzip xz \
        which inetutils >/dev/null
    yes | pacman -Scc >/dev/null 2>&1 || true
    ;;
*)
    echo "image-setup: unknown family $FAMILY" >&2
    exit 1
    ;;
esac

# units that only fail or wait for hardware inside a container (a VM tests them for real)
for u in systemd-udevd.service systemd-udev-trigger.service systemd-udev-settle.service systemd-modules-load.service \
         sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount systemd-firstboot.service \
         getty@tty1.service serial-getty@ttyS0.service console-getty.service systemd-hwdb-update.service \
         systemd-remount-fs.service; do
    systemctl mask "$u" >/dev/null 2>&1 || true
done
# no machine-id baked into the image: systemd creates a fresh one at boot
: >/etc/machine-id
rm -f /var/lib/dbus/machine-id
systemctl set-default multi-user.target >/dev/null 2>&1 || true
echo "image-setup: $FAMILY done"
