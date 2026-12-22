# The builder of the RPM package of simple-ca-lite, for the platform the image is built for. It packs
# by rpmbuild in the Fedora image the program that ./build.py rpm compiles into prebuilt/, and the
# out stage holds the .rpm. The build context is the directory ./build.py rpm prepares: the content
# of src/, the guide in guides/, the program in prebuilt/, LICENSE and the %changelog section in
# changelog.

# The builder image, of every architecture of the build.
ARG BUILDER

FROM ${BUILDER} AS rpm
WORKDIR /build
COPY prebuilt/ bin/
COPY rpm-package-lite/simple-ca-lite.spec LICENSE guides/simple-ca-lite.md changelog ./
ARG RPM_VERSION
ARG RPM_RELEASE
RUN cat changelog >> simple-ca-lite.spec \
 && rpmbuild -bb --define "_sourcedir /build" --define "_rpmdir /build/rpms" \
        --define "rpm_version $RPM_VERSION" --define "rpm_release $RPM_RELEASE" simple-ca-lite.spec

FROM scratch AS out
COPY --from=rpm /build/rpms/*/*.rpm /
