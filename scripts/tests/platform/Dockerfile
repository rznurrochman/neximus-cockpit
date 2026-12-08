# One image per target (scripts/tests/platform/run.sh builds it): the distro's base image with systemd as PID 1.
#   docker build --build-arg BASE=docker.io/library/ubuntu:22.04 --build-arg FAMILY=debian \
#                --build-arg TARGET=ubuntu-22.04 -t nxtest-port-img-ubuntu-22.04 scripts/tests/platform
ARG BASE
FROM ${BASE}
ARG FAMILY
ARG TARGET
ARG SETUP_HASH=none
LABEL org.neximus.nxtest.target="${TARGET}" org.neximus.nxtest.setup-hash="${SETUP_HASH}"
ENV container=docker NXTEST_TARGET=${TARGET} NXTEST_FAMILY=${FAMILY}
COPY image-setup.sh /usr/local/sbin/nxtest-image-setup
RUN sh /usr/local/sbin/nxtest-image-setup "${FAMILY}"
# systemd shuts down cleanly on SIGRTMIN+3 (docker stop)
STOPSIGNAL SIGRTMIN+3
# run.sh passes the init per target (Arch: /usr/lib/systemd/systemd)
CMD ["/sbin/init"]
