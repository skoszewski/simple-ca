# The builder of the RPM package of simple-ca, for the platform the image is built for. It packs by
# rpmbuild in the Fedora image the programs that ./build.py rpm compiles into prebuilt/, and the out
# stage holds the .rpm. The build context is the directory ./build.py rpm prepares: the content of
# src/, the guide in guides/, the programs in prebuilt/, LICENSE and the %changelog section in
# changelog.

# The builder image, of every architecture of the build.
ARG BUILDER

FROM ${BUILDER} AS rpm
WORKDIR /build
COPY prebuilt/ bin/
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
