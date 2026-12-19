# The builder of the RPM package of simple-ca, for the platform the image is built for. The programs
# are compiled in the Go image, or with PROGRAMS=prebuilt taken compiled from prebuilt/, and packed
# by rpmbuild in the Fedora image, and the out stage holds the .rpm. The build context is the
# directory ./build.py rpm prepares: the content of src/, the guide in guides/, LICENSE and the
# %changelog section in changelog.

# The stage of the programs: compiled or prebuilt.
ARG PROGRAMS=compiled

FROM golang:1.27 AS compiled
WORKDIR /build/src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
ARG VERSION=""
ENV CGO_ENABLED=0
RUN mkdir -p /out/bin \
 && for program in .:simple-ca ./cmd/request-cert:request-cert ./cmd/token-setup:token-setup \
        ./cmd/request-token:request-token ./cmd/simple-ca-wif:simple-ca-wif ./cmd/simple-ca-trust:simple-ca-trust; do \
      go build -trimpath -ldflags "-X main.buildVersion=$VERSION" -o "/out/bin/${program#*:}" "${program%:*}" || exit 1; \
    done

FROM scratch AS prebuilt
COPY prebuilt/ /out/bin/

FROM ${PROGRAMS} AS programs

FROM fedora:45 AS rpm
RUN dnf install -y rpm-build systemd-rpm-macros && dnf clean all
WORKDIR /build
COPY --from=programs /out/ ./
COPY rpm-package/simple-ca.spec rpm-package/simple-ca.sysusers LICENSE guides/systemd.md changelog ./
COPY systemd/ systemd/
ARG RPM_VERSION
ARG RPM_RELEASE
RUN mkdir units \
 && for unit in simple-ca.service simple-ca-crl.service simple-ca-crl.timer; do \
      sed 's|/usr/local/bin/|/usr/bin/|' "systemd/$unit" > "units/$unit" || exit 1; \
    done \
 && cat changelog >> simple-ca.spec \
 && rpmbuild -bb --define "_sourcedir /build" --define "_rpmdir /build/rpms" \
        --define "rpm_version $RPM_VERSION" --define "rpm_release $RPM_RELEASE" simple-ca.spec

FROM scratch AS out
COPY --from=rpm /build/rpms/*/*.rpm /
