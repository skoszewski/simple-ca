# The builder of the Debian package of simple-ca-lite, for the platform the image is built for. The
# program is compiled in the image; ./build.py deb writes debian/changelog first, and buildx
# writes the .deb of the out stage to dist/. The guide of the package comes from the build context
# guides, the docs/ of the repository. The temporary files of the build are in a tmpfs on /tmp.

FROM golang:1.27 AS build
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential \
        dpkg-dev \
        debhelper \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build/src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
COPY --from=guides simple-ca-lite.md guides/
COPY debian-package-lite/debian debian/
ARG VERSION=""
RUN --mount=type=tmpfs,target=/tmp SIMPLE_CA_VERSION="$VERSION" dpkg-buildpackage -us -uc -b

FROM scratch AS out
COPY --from=build /build/*.deb /
