# The builder of the Debian package of simple-ca-lite, for the platform the image is built for. It
# packs the program that ./build.py deb compiles into prebuilt/, in the image simple-ca-deb-builder of
# the platform of the engine, so that no platform is emulated. The build context is the directory
# ./build.py deb prepares: the content of src/, the guide in guides/, the program in prebuilt/ and
# debian/changelog of the package. The out stage holds the .deb, which ./build.py deb writes to
# dist/. The temporary files of the build are in a tmpfs on /tmp.

# The builder image, of every architecture of the build.
ARG BUILDER

FROM --platform=$BUILDPLATFORM ${BUILDER} AS build
ARG TARGETARCH
WORKDIR /build/src
COPY . ./
COPY debian-package-lite/debian debian/
RUN --mount=type=tmpfs,target=/tmp dpkg-buildpackage -us -uc -b -d -a"$TARGETARCH"

FROM scratch AS out
COPY --from=build /build/*.deb /
