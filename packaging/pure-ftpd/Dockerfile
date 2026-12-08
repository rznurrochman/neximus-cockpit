# Pure-FTPd for hosts without a distribution package (Arch Linux): built locally as neximus/pure-ftpd:current by
# scripts/lib/ftp-container.sh, run by neximus-pure-ftpd.service, rebuilt weekly by neximus-pure-ftpd-rebuild.timer.
#
# Debian's own pure-ftpd package on purpose (not a third-party image): the container reads /etc/pure-ftpd/conf/*
# through the same pure-ftpd-wrapper as a Debian host, so the panel's Debian configuration and PureDB handling are
# reused unchanged. The host bind-mounts /etc/pure-ftpd (read-only), /var/www/users and the TLS certificate
# (docs/PLATFORMS.md). The base image is pinned; `apt-get upgrade` at build time brings the Debian security updates
# (the weekly rebuild runs without the build cache).
FROM docker.io/library/debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

LABEL org.neximus.image="pure-ftpd" \
      org.opencontainers.image.title="Neximus Cockpit Pure-FTPd" \
      org.opencontainers.image.source="https://github.com/rznurrochman/neximus-cockpit" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get -y upgrade \
    && apt-get install -y --no-install-recommends pure-ftpd \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb \
    && install -d -m 700 /etc/ssl/private \
    && install -d -m 755 /run/pure-ftpd

# pure-ftpd-wrapper turns /etc/pure-ftpd/conf/* into options and execs pure-ftpd in the foreground (no Daemonize file,
# no STANDALONE_OR_INETD): the container's life is the server's. Its PID file goes to /run/pure-ftpd, a tmpfs at run
# time, so the folder is created first.
ENTRYPOINT ["/bin/sh", "-c", "mkdir -p /run/pure-ftpd && exec /usr/sbin/pure-ftpd-wrapper \"$@\"", "pure-ftpd-wrapper"]
