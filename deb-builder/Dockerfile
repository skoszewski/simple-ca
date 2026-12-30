# The image simple-ca-deb-builder, in which make deb with DEB_IMAGE packs the Debian packages of both
# architectures, with the binutils of each, and whose /usr/local/bin/build-repo.sh builds the signed apt
# repository of make apt.

ARG IMAGE_VERSION
FROM ubuntu:${IMAGE_VERSION}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        apt-utils \
        binutils-aarch64-linux-gnu \
        binutils-x86-64-linux-gnu \
        build-essential \
        debhelper \
        dpkg-dev \
        gnupg \
 && rm -rf /var/lib/apt/lists/*
COPY build-repo.sh /usr/local/bin/
