# The builder of the Debian package of simple-ca-lite, for the platform the image is built for. The
# program is compiled in the image of BASE, or with PREBUILT set taken compiled from prebuilt/, for
# which any Debian image is a BASE. The build context is the directory ./build.py deb prepares: the
# content of src/, the guide in guides/ and debian/changelog of the package. The out stage holds the
# .deb, which ./build.py deb writes to dist/. The temporary files of the build are in a tmpfs on
# /tmp.

ARG BASE=golang:1.27

FROM ${BASE} AS build
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential \
        dpkg-dev \
        debhelper \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build/src
ARG PREBUILT=""
COPY go.mod go.sum ./
RUN [ -n "$PREBUILT" ] || go mod download
COPY . ./
COPY debian-package-lite/debian debian/
ARG VERSION=""
RUN --mount=type=tmpfs,target=/tmp SIMPLE_CA_PREBUILT="$PREBUILT" SIMPLE_CA_VERSION="$VERSION" \
    dpkg-buildpackage -us -uc -b

FROM scratch AS out
COPY --from=build /build/*.deb /
