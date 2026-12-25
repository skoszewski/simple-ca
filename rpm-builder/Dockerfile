# The image simple-ca-rpm-builder: Fedora with rpmbuild and the systemd macros of the RPM packages.

ARG IMAGE_VERSION
FROM fedora:${IMAGE_VERSION}
RUN dnf install -y rpm-build systemd-rpm-macros && dnf clean all
