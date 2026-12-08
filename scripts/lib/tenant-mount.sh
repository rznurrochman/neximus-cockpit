# shellcheck shell=bash
# /var/www/users mounted nosuid,nodev (security review X2, docs/SECURITY.md "nosuid"). Sourced by install.sh after
# common.sh. A tenant's container runs as root inside, and its bind mounts reach the tenant's home: without nosuid
# it could leave a setuid-root program there for the tenant to run on the host (and a device node without nodev).
#
# Idempotent. With no fstab entry for the folder: a bind mount of the folder onto itself is added to /etc/fstab
# and mounted now. An fstab entry the administrator made (e.g. a separate disk) is never edited: the folder is
# remounted nosuid,nodev for now and the line to change is printed. Everything done is printed.
# Test hooks: NX_FSTAB (default /etc/fstab), NX_TENANT_DIR (default /var/www/users).

TENANT_MOUNT_DIR=${NX_TENANT_DIR:-/var/www/users}
TENANT_MOUNT_FSTAB=${NX_FSTAB:-/etc/fstab}
TENANT_MOUNT_TAG="# Neximus Cockpit: tenants' homes without setuid programs or device files (docs/SECURITY.md)"

# tenant_mount_fstab_entry: the options field of the fstab line for the folder (empty: none)
tenant_mount_fstab_entry() {
    [ -f "$TENANT_MOUNT_FSTAB" ] || return 0
    awk -v d="$TENANT_MOUNT_DIR" '$0 !~ /^[[:space:]]*#/ && NF >= 4 && ($2 == d || $2 == d "/") { print $4; exit }' "$TENANT_MOUNT_FSTAB"
}

# tenant_mount_has OPTIONS FLAG: is FLAG one of the comma separated OPTIONS?
tenant_mount_has() {
    case ",$1," in *",$2,"*) return 0 ;; *) return 1 ;; esac
}

# tenant_mount_live_ok: the folder is a mount point now, with nosuid and nodev
tenant_mount_live_ok() {
    local o
    o=$(findmnt -n -o OPTIONS --target "$TENANT_MOUNT_DIR" 2>/dev/null | head -n1) || return 1
    mountpoint -q "$TENANT_MOUNT_DIR" 2>/dev/null || return 1
    tenant_mount_has "$o" nosuid && tenant_mount_has "$o" nodev
}

tenant_mount_nosuid() {
    local dir=$TENANT_MOUNT_DIR opts
    info "Tenant homes: $dir nosuid,nodev"
    [ -d "$dir" ] || { [ "$DRY_RUN" = 1 ] || warn "$dir does not exist"; return 0; }
    opts=$(tenant_mount_fstab_entry)
    if [ -z "$opts" ]; then
        info "adding to $TENANT_MOUNT_FSTAB: $dir $dir none bind,nosuid,nodev 0 0"
        info "(a bind mount of the folder onto itself: same files, but setuid bits and device files there are ignored)"
        if [ "$DRY_RUN" != 1 ]; then
            cp -p "$TENANT_MOUNT_FSTAB" "$TENANT_MOUNT_FSTAB.neximus-bak" 2>/dev/null || true
            printf '%s\n%s %s none bind,nosuid,nodev 0 0\n' "$TENANT_MOUNT_TAG" "$dir" "$dir" >>"$TENANT_MOUNT_FSTAB"
        fi
        have systemctl && run_quiet systemctl daemon-reload
    elif ! tenant_mount_has "$opts" nosuid || ! tenant_mount_has "$opts" nodev; then
        warn "$TENANT_MOUNT_FSTAB already mounts $dir (options: $opts) and is left as it is:"
        warn "  add nosuid,nodev to the options of that line, so it stays so after a reboot."
    fi
    if tenant_mount_live_ok; then
        ok "$dir is mounted nosuid,nodev"
        return 0
    fi
    if ! mountpoint -q "$dir" 2>/dev/null; then
        run mount --bind "$dir" "$dir" || { warn "could not bind-mount $dir (container without CAP_SYS_ADMIN?): setuid programs in tenant homes stay possible"; return 0; }
    fi
    # bind mounts take their flags from a remount (util-linux before 2.27 ignores them on the first call)
    if run mount -o remount,bind,nosuid,nodev "$dir" && { [ "$DRY_RUN" = 1 ] || tenant_mount_live_ok; }; then
        ok "$dir is mounted nosuid,nodev now"
    else
        warn "could not remount $dir nosuid,nodev: setuid programs in tenant homes stay possible"
    fi
    return 0
}
