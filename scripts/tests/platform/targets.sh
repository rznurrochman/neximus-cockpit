# shellcheck shell=bash
# Targets of the platform test matrix (sourced by run.sh and matrix.sh).
#
#   target            base image                                 family  os id      major stream init
NXT_TARGET_TABLE="
ubuntu-22.04      docker.io/library/ubuntu:22.04             debian  ubuntu     22    0      /sbin/init
ubuntu-24.04      docker.io/library/ubuntu:24.04             debian  ubuntu     24    0      /sbin/init
debian-12         docker.io/library/debian:12                debian  debian     12    0      /sbin/init
rocky-8           docker.io/rockylinux/rockylinux:8          rhel    rocky      8     0      /sbin/init
rocky-9           docker.io/rockylinux/rockylinux:9          rhel    rocky      9     0      /sbin/init
alma-10           docker.io/library/almalinux:10             rhel    almalinux  10    0      /sbin/init
centos-stream9    quay.io/centos/centos:stream9              rhel    centos     9     1      /sbin/init
centos-stream10   quay.io/centos/centos:stream10             rhel    centos     10    1      /sbin/init
arch              docker.io/library/archlinux:latest         arch    arch       0     0      /usr/lib/systemd/systemd
"

# every target name, in table order
nxt_all_targets() {
    printf '%s\n' "$NXT_TARGET_TABLE" | awk 'NF {print $1}'
}

# accept the image-style spellings too: ubuntu:22.04, rockylinux:8, almalinux:10, centos:stream9, archlinux...
nxt_normalize_target() {
    local t=${1,,}
    t=${t#docker.io/}; t=${t#library/}; t=${t#quay.io/}
    case "$t" in
        ubuntu:22.04|ubuntu22.04|ubuntu2204|ubuntu-2204) t=ubuntu-22.04 ;;
        ubuntu:24.04|ubuntu24.04|ubuntu2404|ubuntu-2404) t=ubuntu-24.04 ;;
        debian:12|debian12|debian:bookworm) t=debian-12 ;;
        rockylinux:8|rockylinux/rockylinux:8|rocky8|rocky:8) t=rocky-8 ;;
        rockylinux:9|rockylinux/rockylinux:9|rocky9|rocky:9) t=rocky-9 ;;
        almalinux:10|almalinux/almalinux:10|alma10|alma:10) t=alma-10 ;;
        centos:stream9|centos/centos:stream9|stream9|centos9|centos-9) t=centos-stream9 ;;
        centos:stream10|centos/centos:stream10|stream10|centos10|centos-10) t=centos-stream10 ;;
        archlinux|archlinux:latest|arch:latest) t=arch ;;
    esac
    printf '%s\n' "$t"
}

# nxt_target_field TARGET N  (1 = target, 2 = image, 3 = family, 4 = os id, 5 = major, 6 = stream, 7 = init)
nxt_target_field() {
    printf '%s\n' "$NXT_TARGET_TABLE" | awk -v t="$1" -v n="$2" '$1 == t {print $n; found=1} END {exit !found}'
}

nxt_known_target() {
    nxt_target_field "$1" 1 >/dev/null
}

# scenarios in the order they run when none are named
# shellcheck disable=SC2034
NXT_SCENARIOS_DEFAULT="platform install login site-php db ftp firewall updates backup mail"
