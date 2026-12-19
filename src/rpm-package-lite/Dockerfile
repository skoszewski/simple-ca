# The builder of the RPM package of simple-ca-lite, for the platform the image is built for. The
# program is compiled in the Go image, or with PROGRAMS=prebuilt taken compiled from prebuilt/, and
# packed by rpmbuild in the Fedora image, and the out stage holds the .rpm. The build context is the
# directory ./build.py rpm prepares: the content of src/, the guide in guides/, LICENSE and the
# %changelog section in changelog.

# The stage of the program: compiled or prebuilt.
ARG PROGRAMS=compiled

FROM golang:1.27 AS compiled
WORKDIR /build/src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
ARG VERSION=""
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.buildVersion=$VERSION" -o /out/bin/simple-ca-lite ./cmd/simple-ca-lite

FROM scratch AS prebuilt
COPY prebuilt/ /out/bin/

FROM ${PROGRAMS} AS programs

FROM fedora:45 AS rpm
RUN dnf install -y rpm-build && dnf clean all
WORKDIR /build
COPY --from=programs /out/ ./
COPY rpm-package-lite/simple-ca-lite.spec LICENSE guides/simple-ca-lite.md changelog ./
ARG RPM_VERSION
ARG RPM_RELEASE
RUN cat changelog >> simple-ca-lite.spec \
 && rpmbuild -bb --define "_sourcedir /build" --define "_rpmdir /build/rpms" \
        --define "rpm_version $RPM_VERSION" --define "rpm_release $RPM_RELEASE" simple-ca-lite.spec

FROM scratch AS out
COPY --from=rpm /build/rpms/*/*.rpm /
