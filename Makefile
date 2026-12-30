# The builds of simple-ca, for GNU Make 3.81 or newer on macOS and Linux.
#
#   make             the programs to bin/
#   make migrations  the migration programs to migrations/bin/
#   make dist        the release archives to dist/
#   make deb         the Debian packages to dist/, on Ubuntu, or with ENGINE and the image DEB_IMAGE
#   make rpm         the RPM packages to dist/, on Fedora, or with ENGINE and the image RPM_IMAGE
#                    On macOS both are for Linux, with the images of the registry REGISTRY.
#   make pkg         the macOS installers of the archives of dist/, on macOS
#   make image       the container image, for the platforms IMAGE_PLATFORMS with ENGINE
#   make apt         the signed apt repository apt/ of the Debian packages of dist/, with ENGINE
#   make dnf         the signed dnf repository dnf/ of the RPM packages of dist/, with ENGINE
#   make site        the web site site/ of the guides, the files of dist/, apt/ and dnf/, for simple-ca serve
#                    --site, or with STANDALONE=1 for a web server of its own
#   make clean       deletes all of these directories, with everything in them
#
# ENGINE is the container engine, container on macOS and docker on Linux by default.
# GOOS and GOARCH name another platform: make GOOS=linux GOARCH=arm64
#
# packaging/windows/build-msi.ps1 builds the Windows installer of an archive of make GOOS=windows dist.

.PHONY: binaries migrations dist deb rpm pkg image apt dnf site clean
.NOTPARALLEL:

# ---- Platform

HOST_OS := $(shell go env GOHOSTOS)
NAMED_OS := $(GOOS)
NAMED := $(GOOS)$(GOARCH)
GOOS ?= $(HOST_OS)
GOARCH ?= $(shell go env GOHOSTARCH)
export GOOS GOARCH
export CGO_ENABLED := 0

EXE := $(if $(filter windows,$(GOOS)),.exe)
SUFFIX := $(if $(NAMED),-$(GOOS)-$(GOARCH))$(EXE)

# ---- Version, x.y.z or x.y.z-REVISION of the newest entry of CHANGELOG.md

hash := \#
VERSION := $(shell sed -n 's/^$(hash)$(hash) \([0-9][0-9A-Za-z.-]*\).*/\1/p' CHANGELOG.md | head -n 1)
UPSTREAM := $(shell echo '$(VERSION)' | sed 's/-[0-9]*$$//')
REVISION := $(or $(patsubst $(UPSTREAM)-%,%,$(filter-out $(UPSTREAM),$(VERSION))),1)
tagged = git rev-parse -q --verify refs/tags/v$1 >/dev/null
DEV_VERSION := $(shell if $(call tagged,$(VERSION)); then git describe --tags --match 'v[0-9]*' --dirty; \
	else echo 'v$(VERSION)-rc'; fi)
# The packages of a version without a tag are release candidates.
RC := $(shell $(call tagged,$(UPSTREAM)) || echo rc)

# ---- Go programs

CA_PROGRAMS := simple-ca request-cert token-setup request-token simple-ca-wif
LITE_PROGRAMS := simple-ca-lite
# simple-ca-trust is a Go program on Linux only.
GO_TRUST := $(if $(filter linux,$(GOOS)),simple-ca-trust)

# The go commands of a development build and of a release build of the version $1, which ignores go.work.
dev_build = go build -ldflags "-X main.buildVersion=$(DEV_VERSION)"
release_build = GOWORK=off go build -trimpath -ldflags "-X main.buildVersion=$1"

# The package of the program $1 in src/, and the resource file with its file version, which go build links into
# the Windows program.
package = $(if $(filter simple-ca,$1),.,./cmd/$1)
resource = $(call package,$1)/resource_windows_$(GOARCH).syso

# Write the resource file of the program $1 with the version of CHANGELOG.md. goversioninfo runs on this system,
# so it is compiled without GOOS and GOARCH.
write_resource = env -u GOOS -u GOARCH go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0 \
	-64 -arm=$(if $(filter arm64,$(GOARCH)),true,false) -propagate-ver-strings \
	-file-version $(UPSTREAM) -product-version $(UPSTREAM) -description $1 -internal-name $1 \
	-original-name $1.exe -o $(call resource,$1) ../packaging/windows/versioninfo.json

# Compile the programs $1 to the directory $2 with the go command $3 and the file name suffix $4.
compile = mkdir -p $2 && cd src $(foreach p,$1,$(if $(EXE),&& $(call write_resource,$p)) \
	&& $3 -o ../$2/$p$4 $(call package,$p) $(if $(EXE),&& rm -f $(call resource,$p)))

# ---- simple-ca-trust of macOS, built on macOS, and of Windows, built with the .NET SDK 10 or newer, to the
# file $1 with the version $2; the file version of the Windows program is that of CHANGELOG.md

# Set for a Windows build when the SDK is there.
DOTNET := $(if $(filter windows,$(GOOS)),$(shell dotnet --list-sdks 2>/dev/null | grep -o '^[1-9][0-9]\.'))

ifeq ($(HOST_OS)/$(GOOS)/$(GOARCH),darwin/darwin/arm64)
SWIFT_BUILD := swift build -c release --arch arm64 --package-path .build/trust-macos
define native_trust
rm -rf .build/trust-macos && mkdir -p .build/trust-macos
cp -R trust/macos/Package.swift trust/macos/Sources .build/trust-macos/
echo 'let version = "$2"' > .build/trust-macos/Sources/simple-ca-trust/Version.swift
$(SWIFT_BUILD)
cp "$$($(SWIFT_BUILD) --show-bin-path)/simple-ca-trust" $1
rm -rf .build/trust-macos
endef
else ifneq ($(DOTNET),)
define native_trust
rm -rf .build/trust-windows
cp trust/windows/simple-ca-trust.csproj.in trust/windows/simple-ca-trust.csproj
Version=$(UPSTREAM) InformationalVersion=$2 dotnet publish trust/windows/simple-ca-trust.csproj -c Release \
	-r win-$(GOARCH:amd64=x64) -o .build/trust-windows
cp .build/trust-windows/simple-ca-trust.exe $1
rm -rf .build/trust-windows
endef
else ifneq ($(GOOS),linux)
# make goes on without it, and make dist fails.
native_trust = @echo "$@: simple-ca-trust for $(GOOS)/$(GOARCH) cannot be built on this system" >&2$(if $(filter dist,$@),; exit 1)
endif

# ---- Programs and archives

binaries:
	$(call compile,$(CA_PROGRAMS) $(LITE_PROGRAMS) $(GO_TRUST),bin,$(dev_build),$(SUFFIX))
	$(call native_trust,bin/simple-ca-trust$(SUFFIX),dev)

migrations:
	mkdir -p migrations/bin
	cd migrations $(foreach v,$(patsubst migrations/%/main.go,%,$(wildcard migrations/*/main.go)),\
		&& GOWORK=off go build -trimpath -ldflags "-s -w" -o bin/simple-ca-migration-$v$(SUFFIX) ./$v)

ARCHIVE := $(if $(EXE),zip -q,tar -czf)
ARCHIVE_SUFFIX := $(UPSTREAM)-$(GOOS)-$(GOARCH)$(if $(EXE),.zip,.tar.gz)

# Pack the content of .build/pack to the archive $1 of dist/.
define pack
mkdir -p dist && rm -f dist/$1-$(ARCHIVE_SUFFIX)
cd .build/pack && $(ARCHIVE) ../../dist/$1-$(ARCHIVE_SUFFIX) *
rm -rf .build/pack
endef

dist:
	rm -rf .build/pack
	$(call compile,$(CA_PROGRAMS) $(GO_TRUST),.build/pack,$(call release_build,v$(UPSTREAM)),$(EXE))
	$(call native_trust,.build/pack/simple-ca-trust$(EXE),v$(UPSTREAM))
	$(call pack,simple-ca)
	$(call compile,$(LITE_PROGRAMS),.build/pack,$(call release_build,v$(UPSTREAM)),$(EXE))
	$(call pack,simple-ca-lite)

# ---- Packages and installers

ENGINE ?= $(if $(filter darwin,$(HOST_OS)),container,docker)

# End the build unless it runs on and for the system $1, with the command $2; $3 names both.
need = @test $(HOST_OS)/$(GOOS) = $1/$1 && command -v $2 >/dev/null || { echo "make $@ needs $3" >&2; exit 1; }

# End the build of a Linux package unless it is for Linux with ENGINE for the image $1, or without an image
# also on Linux with the command $2 of the system $3.
need_packer = $(if $1,@test $(GOOS) = linux && command -v $(ENGINE) >/dev/null || \
	{ echo "make $@ with an image needs GOOS=linux and $(ENGINE)" >&2; exit 1; },$(call need,linux,$2,$3 with $2 or an image))

# Start of a command that runs in the directory $2 of .build/$1: here, or with ENGINE in the image $3, where
# .build/$1 is /build. In a job of a Gitea runner, GITEA_DOCKER_WORKSPACE is the path of this directory for
# the Docker engine.
pack_in = $(if $3,$(ENGINE) run --rm --user "$$(id -u):$$(id -g)" \
	-v "$${GITEA_DOCKER_WORKSPACE:-$(CURDIR)}/.build/$1:/build" -w /build/$2 $3,cd .build/$1/$2 &&)

PACKAGE_BUILD = $(call release_build,v$(UPSTREAM)$(RC:%=-%))
PACKAGE_VERSION := $(UPSTREAM)$(RC:%=~%)
MAINTAINER := Slawomir Koszewski <slawek@koszewscy.waw.pl>

# Print the text of the newest entry of CHANGELOG.md.
define newest_entry
awk '/^## / { entry++; next } entry == 1' CHANGELOG.md
endef

# Print the text of the newest entry for debian/changelog: the summary on one line, then the items.
define deb_entry
$(newest_entry) | awk '/^- / { if (!items++) print "\n"; print "  * " substr($$0, 3); next } \
	items && /^  [^ ]/ { print "  " $$0 } \
	!items && NF { printf "%s%s", (words++ ? " " : "  "), $$0 }'
endef

# The images in which ENGINE packs the compiled programs of the Debian and the RPM packages, on macOS those of
# the registry REGISTRY by default. Without them, the dpkg-buildpackage and the rpmbuild of this system pack them.
ifeq ($(HOST_OS),darwin)
DEB_IMAGE ?= $(REGISTRY)/simple-ca-deb-builder:26.04
RPM_IMAGE ?= $(REGISTRY)/simple-ca-rpm-builder:45
endif

# Build the Debian package $1 of the directory src/$2 with the guide $3 and the programs $4.
define deb_package
rm -rf .build/deb-$1 && mkdir -p .build/deb-$1 dist
cp -R src .build/deb-$1/src
cp -R src/$2/debian .build/deb-$1/src/debian
mkdir .build/deb-$1/src/guides && cp docs/$3 .build/deb-$1/src/guides/
{ echo '$1 ($(PACKAGE_VERSION)-$(REVISION)) unstable; urgency=medium'; echo; $(deb_entry); echo; \
	echo " -- $(MAINTAINER)  $$(date -uR)"; } > .build/deb-$1/src/debian/changelog
$(call compile,$4,.build/deb-$1/src/prebuilt,$(PACKAGE_BUILD))
$(call pack_in,deb-$1,src,$(DEB_IMAGE)) dpkg-buildpackage -us -uc -b -d -a$(GOARCH)
cp .build/deb-$1/*.deb dist/
rm -rf .build/deb-$1
endef

RPM_ARCH := $(patsubst arm64,aarch64,$(GOARCH:amd64=x86_64))
# The directory of the RPM package $1 for rpmbuild.
rpm_dir = $(if $(RPM_IMAGE),/build,$(CURDIR)/.build/rpm-$1)

# Build the RPM package $1 of the directory src/$2 with the guide $3 and the programs $4.
define rpm_package
rm -rf .build/rpm-$1 && mkdir -p .build/rpm-$1/units dist
cp src/$2/$1.* LICENSE docs/$3 .build/rpm-$1/
for unit in simple-ca.service simple-ca-crl.service simple-ca-crl.timer; do \
	sed 's|/usr/local/bin/|/usr/bin/|' src/systemd/$$unit > .build/rpm-$1/units/$$unit || exit 1; done
{ echo '%changelog'; \
	echo "* $$(LC_ALL=C date -u '+%a %b %d %Y') $(MAINTAINER) - $(PACKAGE_VERSION)-$(REVISION)"; \
	$(newest_entry) | sed -n 's/%/%%/g; /^- /p; /^  [^ ]/p'; } >> .build/rpm-$1/$1.spec
$(call compile,$4,.build/rpm-$1/bin,$(PACKAGE_BUILD))
$(call pack_in,rpm-$1,,$(RPM_IMAGE)) rpmbuild -bb --target $(RPM_ARCH) --define "_topdir $(rpm_dir)" \
	--define "_sourcedir $(rpm_dir)" --define "_rpmdir $(rpm_dir)/rpms" \
	--define "rpm_version $(PACKAGE_VERSION)" --define "rpm_release $(REVISION)" $1.spec
cp .build/rpm-$1/rpms/*/*.rpm dist/
rm -rf .build/rpm-$1
endef

# On macOS, the packages are for Linux when GOOS is not named.
ifeq ($(HOST_OS)/$(NAMED_OS),darwin/)
deb rpm:
	@$(MAKE) --no-print-directory GOOS=linux $@
else
deb:
	$(call need_packer,$(DEB_IMAGE),dpkg-buildpackage,Ubuntu)
	$(call deb_package,simple-ca,debian-package,systemd.md,$(CA_PROGRAMS) $(GO_TRUST))
	$(call deb_package,simple-ca-lite,debian-package-lite,simple-ca-lite.md,$(LITE_PROGRAMS))

rpm:
	$(call need_packer,$(RPM_IMAGE),rpmbuild,Fedora)
	$(call rpm_package,simple-ca,rpm-package,systemd.md,$(CA_PROGRAMS) $(GO_TRUST))
	$(call rpm_package,simple-ca-lite,rpm-package-lite,simple-ca-lite.md,$(LITE_PROGRAMS))
endif

PKG_SUFFIX := $(UPSTREAM)-darwin-arm64

# Build the installer of the archive $1 of dist/, which holds the program $2, with the script $3 of the package.
# The files of packaging/macos are those of simple-ca, and take the name $1.
define mac_package
@test -f dist/$1-$(PKG_SUFFIX).tar.gz || { echo "dist/$1-$(PKG_SUFFIX).tar.gz is missing; build it with: make dist" >&2; exit 1; }
rm -rf .build/pkg
install -d -m 0755 .build/pkg/payload .build/pkg/scripts .build/pkg/packages .build/pkg/resources
tar -xf dist/$1-$(PKG_SUFFIX).tar.gz -C .build/pkg/payload
@test -f .build/pkg/payload/$2 || { echo "dist/$1-$(PKG_SUFFIX).tar.gz has no $2" >&2; exit 1; }
sed 's/simple-ca/$1/g' packaging/macos/simple-ca-uninstall > .build/pkg/payload/$1-uninstall
chmod 0755 .build/pkg/payload/$1-uninstall
$(if $3,install -m 0755 packaging/macos/$3 .build/pkg/scripts/)
cp LICENSE .build/pkg/resources/LICENSE.txt
sed 's/simple-ca/$1/g; s/@VERSION@/$(UPSTREAM)/' packaging/macos/distribution.xml > .build/pkg/distribution.xml
pkgbuild --root .build/pkg/payload --identifier pl.waw.koszewscy.$1 --version $(UPSTREAM) \
	--install-location /usr/local/bin --ownership recommended $(if $3,--scripts .build/pkg/scripts) \
	.build/pkg/packages/$1.pkg
rm -f dist/$1-[0-9]*-darwin-arm64.pkg
productbuild --distribution .build/pkg/distribution.xml --package-path .build/pkg/packages \
	--resources .build/pkg/resources dist/$1-$(PKG_SUFFIX).pkg
rm -rf .build/pkg
endef

pkg:
	$(call need,darwin,pkgbuild,macOS with pkgbuild)
	$(call mac_package,simple-ca,simple-ca-trust,postinstall)
	$(call mac_package,simple-ca-lite,simple-ca-lite)

# ---- Container image

IMAGE_PLATFORMS ?= linux/amd64,linux/arm64

comma := ,
IMAGE_DIRS := $(patsubst linux/%,.build/linux-%,$(subst $(comma), ,$(IMAGE_PLATFORMS)))
# The names of the image, below each registry of SIMPLE_CA_REGISTRY when it is set.
IMAGE_NAMES := $(or $(patsubst %,%/simple-ca,$(SIMPLE_CA_REGISTRY:/=)),simple-ca)

.PHONY: $(IMAGE_DIRS)
$(IMAGE_DIRS): .build/linux-%:
	rm -rf $@
	export GOOS=linux GOARCH=$*; $(call compile,$(CA_PROGRAMS),$@,$(call release_build,v$(UPSTREAM)))

image: $(IMAGE_DIRS)
	$(if $(filter docker,$(ENGINE)),docker buildx,$(ENGINE)) build --platform $(IMAGE_PLATFORMS) \
		--label org.opencontainers.image.title=simple-ca --label org.opencontainers.image.version=$(VERSION) \
		$(foreach name,$(IMAGE_NAMES),-t $(name):$(VERSION) -t $(name):latest) -f src/Dockerfile .build

# ---- apt and dnf repositories

# The version of the packages of both kinds.
FULL_VERSION := $(PACKAGE_VERSION)-$(REVISION)
# The images whose build-repo.sh indexes and signs the repositories.
APT_IMAGE ?= $(REGISTRY)/simple-ca-deb-builder:26.04
DNF_IMAGE ?= $(REGISTRY)/simple-ca-rpm-builder:45

# Build the repository $1/ of the packages $2 in the image $3. The signing key and its passphrase are the files
# SIMPLE_CA_GPG_KEY_FILE and SIMPLE_CA_GPG_PASSPHRASE_FILE. The copies for the container are removed also when a
# command fails.
define repository
rm -rf .build/$1
mkdir -p .build/$1/repo
cp $2 .build/$1/repo/
set -e; trap 'rm -rf .build/$1/secrets' EXIT; \
mkdir -m 700 .build/$1/secrets; \
install -m 600 "$$SIMPLE_CA_GPG_KEY_FILE" .build/$1/secrets/gpg_key; \
if [ -n "$$SIMPLE_CA_GPG_PASSPHRASE_FILE" ]; then \
	install -m 600 "$$SIMPLE_CA_GPG_PASSPHRASE_FILE" .build/$1/secrets/gpg_passphrase; \
fi; \
$(ENGINE) run --rm --user "$$(id -u):$$(id -g)" --tmpfs /tmp -v "$(CURDIR)/.build/$1/repo:/repo" \
	-v "$(CURDIR)/.build/$1/secrets:/run/secrets" -w /repo $3 sh /usr/local/bin/build-repo.sh
rm -rf $1
mv .build/$1/repo $1
rm -rf .build/$1
endef

apt:
	$(call repository,apt,dist/simple-ca_$(FULL_VERSION)_*.deb dist/simple-ca-lite_$(FULL_VERSION)_*.deb,$(APT_IMAGE))

dnf:
	$(call repository,dnf,dist/simple-ca-$(FULL_VERSION).*.rpm dist/simple-ca-lite-$(FULL_VERSION).*.rpm,$(DNF_IMAGE))

# ---- Site

# The archives and installers, and the packages, of the version.
DOWNLOADS := dist/*-$(UPSTREAM)-*-* dist/*[-_]$(FULL_VERSION)[._]*

# End the build when the repository $1/ is there without the files $2 of the version.
same_version = @test ! -f $1/key.asc || ls $2 >/dev/null 2>&1 || \
	{ echo "$1/ is not of the version $(FULL_VERSION); build it with: make $1" >&2; exit 1; }

site:
	$(call same_version,apt,apt/simple-ca_$(FULL_VERSION)_*.deb)
	$(call same_version,dnf,dnf/simple-ca-$(FULL_VERSION).*.rpm)
	rm -rf site
	mkdir site
	for file in $(DOWNLOADS); do \
		if [ -f "$$file" ]; then mkdir -p site/downloads && cp "$$file" site/downloads/ || exit 1; fi; \
	done
	if [ -d site/downloads ]; then \
		cd site/downloads && for file in *; do shasum -a 256 "$$file" > "$$file.sha256" || exit 1; done; \
	fi
	if [ -f apt/key.asc ]; then cp -R apt site/apt; fi
	if [ -f dnf/key.asc ]; then cp -R dnf site/dnf; fi
	cd tools/site && env -u GOOS -u GOARCH GOWORK=off go run . $(if $(STANDALONE),,--serve) $(VERSION) \
		../../docs ../../site ../../src/templates/theme.html
ifdef STANDALONE
	mkdir -p site/assets/webui
	cp src/assets/tailwindcss-browser-4.3.3.js site/assets/
	cp $(addprefix src/assets/webui/,theme.js time.js copy.js outline.js) site/assets/webui/
endif

# ---- Clean

clean:
	rm -rf bin migrations/bin dist apt dnf site .build
