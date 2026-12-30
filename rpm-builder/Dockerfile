# The image simple-ca-rpm-builder: Fedora with rpmbuild and the systemd macros of the RPM packages, and
# /usr/local/bin/build-repo.sh, which builds the signed dnf repository of make dnf.

ARG IMAGE_VERSION
FROM fedora:${IMAGE_VERSION}
RUN dnf install -y createrepo_c gnupg2 rpm-build rpm-sign systemd-rpm-macros && dnf clean all
COPY build-repo.sh /usr/local/bin/
