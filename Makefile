# The builds of simple-ca, for GNU Make 3.81 or newer and a POSIX shell, that of Git on Windows.
#
#   make             the programs to bin/
#   make migrations  the migration programs to migrations/bin/
#   make dist        the release archives to dist/
#   make deb         the Debian packages to dist/, on Ubuntu
#   make rpm         the RPM packages to dist/, on Fedora
#   make pkg         the macOS installer of the archive of dist/, on macOS
#   make msi         the Windows installer of the archive of dist/, on Windows
#   make image       the container image, for the platforms IMAGE_PLATFORMS with ENGINE, docker or container
#
# GOOS and GOARCH name another platform: make GOOS=linux GOARCH=arm64

.PHONY: binaries migrations dist deb rpm pkg msi image
.NOTPARALLEL:

# ---- Platform

HOST_OS := $(shell go env GOHOSTOS)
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

# Compile the programs $1 to the directory $2 with the go command $3 and the file name suffix $4.
compile = mkdir -p $2 && cd src $(foreach p,$1,&& $3 -o ../$2/$p$4 $(if $(filter simple-ca,$p),.,./cmd/$p))

# ---- simple-ca-trust of macOS, built on macOS, and of Windows, built with the .NET SDK 10 or newer, to the
# file $1 with the version $2

# Set for a Windows build when the SDK is there; on Windows the build fails without it.
DOTNET := $(if $(filter windows,$(GOOS)),$(or $(filter windows,$(HOST_OS)),\
	$(shell dotnet --list-sdks 2>/dev/null | grep -o '^[1-9][0-9]\.')))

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
InformationalVersion=$2 dotnet publish trust/windows/simple-ca-trust.csproj -c Release \
	-r win-$(GOARCH:amd64=x64) -o .build/trust-windows
cp .build/trust-windows/simple-ca-trust.exe $1
rm -rf .build/trust-windows
endef
else ifneq ($(GOOS),linux)
native_trust = @echo "note: simple-ca-trust for $(GOOS)/$(GOARCH) is not built on this system; skipped" >&2
endif

# ---- Programs and archives

binaries:
	$(call compile,$(CA_PROGRAMS) $(LITE_PROGRAMS) $(GO_TRUST),bin,$(dev_build),$(SUFFIX))
	$(call native_trust,bin/simple-ca-trust$(SUFFIX),dev)

migrations:
	mkdir -p migrations/bin
	cd migrations $(foreach v,$(patsubst migrations/%/main.go,%,$(wildcard migrations/*/main.go)),\
		&& GOWORK=off go build -trimpath -ldflags "-s -w" -o bin/simple-ca-migration-$v$(SUFFIX) ./$v)

# Windows has no zip, but its own tar writes zip files.
ZIP := $(if $(filter windows,$(HOST_OS)),"$$SYSTEMROOT/System32/tar.exe" -a -cf,zip -q)
ARCHIVE := $(if $(EXE),$(ZIP),tar -czf)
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

# End the build unless it runs on and for the system $1, with the command $2; $3 names both.
need = @test $(HOST_OS)/$(GOOS) = $1/$1 && command -v $2 >/dev/null || { echo "make $@ needs $3" >&2; exit 1; }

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

# Build the Debian package $1 of the directory src/$2 with the guide $3 and the programs $4.
define deb_package
rm -rf .build/deb-$1 && mkdir -p .build/deb-$1 dist
cp -R src .build/deb-$1/src
cp -R src/$2/debian .build/deb-$1/src/debian
mkdir .build/deb-$1/src/guides && cp docs/$3 .build/deb-$1/src/guides/
{ echo '$1 ($(PACKAGE_VERSION)-$(REVISION)) unstable; urgency=medium'; echo; $(deb_entry); echo; \
	echo " -- $(MAINTAINER)  $$(date -uR)"; } > .build/deb-$1/src/debian/changelog
$(call compile,$4,.build/deb-$1/src/prebuilt,$(PACKAGE_BUILD))
cd .build/deb-$1/src && dpkg-buildpackage -us -uc -b -d -a$(GOARCH)
cp .build/deb-$1/*.deb dist/
rm -rf .build/deb-$1
endef

deb:
	$(call need,linux,dpkg-buildpackage,Ubuntu with dpkg-buildpackage)
	$(call deb_package,simple-ca,debian-package,systemd.md,$(CA_PROGRAMS) $(GO_TRUST))
	$(call deb_package,simple-ca-lite,debian-package-lite,simple-ca-lite.md,$(LITE_PROGRAMS))

RPM_ARCH := $(patsubst arm64,aarch64,$(GOARCH:amd64=x86_64))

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
rpmbuild -bb --target $(RPM_ARCH) --define "_topdir $(CURDIR)/.build/rpm-$1" \
	--define "_sourcedir $(CURDIR)/.build/rpm-$1" --define "_rpmdir $(CURDIR)/.build/rpm-$1/rpms" \
	--define "rpm_version $(PACKAGE_VERSION)" --define "rpm_release $(REVISION)" .build/rpm-$1/$1.spec
cp .build/rpm-$1/rpms/*/*.rpm dist/
rm -rf .build/rpm-$1
endef

rpm:
	$(call need,linux,rpmbuild,Fedora with rpmbuild)
	$(call rpm_package,simple-ca,rpm-package,systemd.md,$(CA_PROGRAMS) $(GO_TRUST))
	$(call rpm_package,simple-ca-lite,rpm-package-lite,simple-ca-lite.md,$(LITE_PROGRAMS))

PKG := simple-ca-$(UPSTREAM)-darwin-arm64

pkg:
	$(call need,darwin,pkgbuild,macOS with pkgbuild)
	@test -f dist/$(PKG).tar.gz || { echo "dist/$(PKG).tar.gz is missing; build it with: make dist" >&2; exit 1; }
	rm -rf .build/pkg
	install -d -m 0755 .build/pkg/payload .build/pkg/scripts .build/pkg/packages .build/pkg/resources
	tar -xf dist/$(PKG).tar.gz -C .build/pkg/payload
	@test -f .build/pkg/payload/simple-ca-trust || { echo "dist/$(PKG).tar.gz has no simple-ca-trust" >&2; exit 1; }
	install -m 0755 packaging/macos/simple-ca-uninstall .build/pkg/payload/
	install -m 0755 packaging/macos/postinstall .build/pkg/scripts/
	cp LICENSE .build/pkg/resources/LICENSE.txt
	sed 's/@VERSION@/$(UPSTREAM)/' packaging/macos/distribution.xml > .build/pkg/distribution.xml
	pkgbuild --root .build/pkg/payload --identifier pl.waw.koszewscy.simple-ca --version $(UPSTREAM) \
		--install-location /usr/local/bin --ownership recommended --scripts .build/pkg/scripts \
		.build/pkg/packages/simple-ca.pkg
	rm -f dist/simple-ca-*-darwin-arm64.pkg
	productbuild --distribution .build/pkg/distribution.xml --package-path .build/pkg/packages \
		--resources .build/pkg/resources dist/$(PKG).pkg
	rm -rf .build/pkg

MSI := simple-ca-$(UPSTREAM)-windows-$(GOARCH)
WIX_EXTENSIONS := WixToolset.Util.wixext WixToolset.UI.wixext

# The license page of the installer shows LICENSE as an RTF file.
msi:
	$(call need,windows,wix,Windows with WiX 7.0.1)
	@test -f dist/$(MSI).zip || { echo "dist/$(MSI).zip is missing; build it with: make dist" >&2; exit 1; }
	rm -rf .build/msi && mkdir -p .build/msi/programs
	"$$SYSTEMROOT/System32/tar.exe" -xf dist/$(MSI).zip -C .build/msi/programs
	{ printf '%s\n' '{\rtf1\ansi\deff0{\fonttbl{\f0 Tahoma;}}\fs18'; \
		tr -d '\r' < LICENSE | sed 's/[\\{}]/\\&/g; s/$$/\\par/'; printf '}'; } > .build/msi/license.rtf
	$(foreach extension,$(WIX_EXTENSIONS),wix extension add --global $(extension)/7.0.1 &&) true
	rm -f dist/simple-ca-*-windows-$(GOARCH).msi
	wix build packaging/windows/simple-ca.wxs -arch $(GOARCH:amd64=x64) $(WIX_EXTENSIONS:%=-ext %) \
		-d Version=$(UPSTREAM) -d "Programs=$(CURDIR)/.build/msi/programs" \
		-bindvariable "WixUILicenseRtf=$(CURDIR)/.build/msi/license.rtf" -o dist/$(MSI).msi
	rm -rf .build/msi

# ---- Container image

ENGINE ?= $(if $(filter darwin,$(HOST_OS)),container,docker)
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
