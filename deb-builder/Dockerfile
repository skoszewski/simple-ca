# The image simple-ca-deb-builder of ./build.py setup, in which ./build.py deb packs the Debian
# packages of both architectures, with the binutils of each.

ARG IMAGE_VERSION
FROM ubuntu:${IMAGE_VERSION}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        binutils-aarch64-linux-gnu \
        binutils-x86-64-linux-gnu \
        build-essential \
        debhelper \
        dpkg-dev \
 && rm -rf /var/lib/apt/lists/*
