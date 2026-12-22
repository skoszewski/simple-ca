# The image simple-ca-rpm-builder of ./build.py setup, in which ./build.py rpm packs the RPM
# packages.

ARG IMAGE_VERSION
FROM fedora:${IMAGE_VERSION}
RUN dnf install -y rpm-build systemd-rpm-macros && dnf clean all
