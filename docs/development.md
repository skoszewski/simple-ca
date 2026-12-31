---
title: Development
---

## Layout

The Go module, `github.com/skoszewski/simple-ca/src`, is `src/`, with everything the programs
embed, the systemd units and the Debian and RPM package sources; it is the build context of
`src/Dockerfile.test`. The build context of the image `simple-ca` is `.build/`, with the compiled
programs.

The `Makefile` builds everything but the Windows installers, with GNU Make 3.81 or newer on macOS and
Linux, and needs Go. The scripts of `packaging/windows/` build on Windows, with Windows PowerShell 5.1
or newer. Both write the programs to `bin/`, the files of a release to `dist/`, and the intermediate
files of a build to `.build/`, which `.gitignore` leaves out.

| Command | Builds | Runs on |
| --- | --- | --- |
| `make` | [the programs](#programs) | macOS, Linux |
| `make migrations` | [the migration programs](#programs) | macOS, Linux |
| `make dist` | [the release archives](#release-archives) | macOS, Linux |
| `make deb` | [the Debian packages](#debian-packages) | macOS, Ubuntu; with a builder image Linux |
| `make rpm` | [the RPM packages](#rpm-packages) | macOS, Fedora; with a builder image Linux |
| `make pkg` | [the macOS installers](#macos-installer) | macOS |
| `make image` | [the container image](#container-image) | macOS, Linux |
| `make apt` | [the apt repository](#apt-and-dnf-repositories) | macOS, Linux |
| `make dnf` | [the dnf repository](#apt-and-dnf-repositories) | macOS, Linux |
| `make site` | [the web site](#site) | macOS, Linux |
| `packaging\windows\build-binaries.ps1` | [the programs](#programs) | Windows |
| `packaging\windows\create-archive.ps1` | [archives of these programs](#programs) | Windows |
| `packaging\windows\build-msi.ps1` | [the Windows installer](#windows-installer) of an archive | Windows |
| `packaging\windows\validate-msi.ps1` | nothing, it [validates an installer](#windows-installer) | Windows |

`make clean` deletes everything the builds wrote: `bin/`, `migrations/bin/`, `dist/`, `apt/`, `dnf/`, `site/`
and `.build/`, with every file in them, also the installers built on Windows and the files of other versions.
The container images stay.

`GOOS` and `GOARCH` name another platform, as in `make GOOS=linux GOARCH=arm64 dist`.
[The local build](#local-build) makes the archives, packages, installers and the image in one run.

With a `go.work` in the root of the checkout, which `.gitignore` leaves out, the development builds,
of `make` alone and of `build-binaries.ps1`, use its modules, such as a checkout of `simple-storage`
beside this one. The release builds, `dist`, `deb`, `rpm` and `image`, use the versions of `go.mod`
alone.

## Programs

```sh
make                          # build the programs for the host to bin/
make GOOS=linux GOARCH=arm64  # build bin/simple-ca-linux-arm64 and the others for this platform
make migrations               # build the programs of migrations/ to migrations/bin/
make GOOS=linux GOARCH=amd64 migrations
                              # build migrations/bin/simple-ca-migration-1.42.0-linux-amd64
                              # and the others for this platform
```

`make` builds `simple-ca`, `request-cert`, `token-setup`, `request-token`, `simple-ca-wif`,
`simple-ca-lite` and [`simple-ca-trust`](#simple-ca-trust). A platform named with `GOOS` or `GOARCH`
is part of the file names.

`make migrations` builds each `migrations/VERSION/main.go`, a program of the module of `migrations/`,
outside that of `src/`, on the Go standard library and `migrations/lib`, which holds what the programs
share, to `migrations/bin/simple-ca-migration-VERSION`.

On Windows, a script builds the same programs, with Go, Git and the .NET SDK 10 or newer, and another
packs them into archives of `dist\`, which `build-msi.ps1` takes. `-Arch amd64` or `-Arch arm64`, given
to both, names the architecture:

```powershell
.\packaging\windows\build-binaries.ps1
.\packaging\windows\create-archive.ps1
```

While the newest `CHANGELOG.md` entry is not tagged, the Go programs of a development build are its
release candidate: `simple-ca --version` prints `simple-ca version v1.7.0-rc` for an open `1.7.0`
entry. Once the entry is tagged, they are given the version `git describe --tags --dirty` names from
the newest `v` tag, such as `v1.7.0` at the tag, `v1.7.0-2-g1a2b3c4` two commits later, with `-dirty`
for uncommitted changes. `simple-ca-trust` of macOS and Windows reports `dev`.
The file version of the Windows programs, which Windows Installer compares in an upgrade, is always
the version of the newest `CHANGELOG.md` entry. For the Go programs, the builds write it with
`goversioninfo`, which `go run` downloads, and `packaging/windows/versioninfo.json` to a `.syso` file
in the package of the program, and remove the file after the build.

## Tests

The tests need `openssl` on the `PATH`. They run in a shell without variables whose name starts with
`SIMPLE_CA_`, such as `SIMPLE_CA_DIR` or `SIMPLE_CA_KEY_PASSWORD_FILE`, which the programs under test
would read:

```sh
cd src
gofmt -l .
go vet ./...
go test ./...
```

`gofmt -l` names the files that are not formatted. The migrations are a module of their own, without
tests:

```sh
cd migrations
gofmt -l .
GOWORK=off go vet ./...
```

The image of `src/Dockerfile.test` runs the tests on Linux as the user 1000 while it is built, and
nothing of the environment of the shell reaches them:

```sh
docker buildx build -f src/Dockerfile.test --progress plain --output type=cacheonly src
```

The links of the guides are checked when the [site](#site) is written.
`tests/oidc-vault/README.md` describes the tests of the OIDC sign-in against Vault.

## simple-ca-trust

`simple-ca-trust` is the Go program of `src/cmd/simple-ca-trust/` on Linux, and on macOS and Windows a
program of the platform's own toolset, which `make` and `make dist` build with the rest:

- for `linux/*` on any host;
- for `darwin/arm64` on a Mac with Apple silicon, with Swift 6.4 or later, from the package in
  `trust/macos/`;
- for `windows/*` on any host with the .NET SDK 10 or newer, from `trust/windows/`, as a single
  `simple-ca-trust.exe` that runs on the .NET 10 runtime installed on the machine.

Where it cannot be built, `make` prints a note and builds the other programs, and `make dist` fails. The
project file of the Windows version, `trust/windows/simple-ca-trust.csproj`, is copied from
`simple-ca-trust.csproj.in` for each build. [Trust stores](trust.md#building) has the commands for
building it by hand.

## Release archives

```sh
make dist                              # the archives for the host
make GOOS=windows GOARCH=amd64 dist    # the archives for this platform
```

`make dist` writes two archives to `dist/`, each a `.zip` for Windows:

- `simple-ca-X.Y.Z-<goos>-<goarch>.tar.gz` with `simple-ca`, `request-cert`, `token-setup`,
  `request-token`, `simple-ca-wif` and `simple-ca-trust`;
- `simple-ca-lite-X.Y.Z-<goos>-<goarch>.tar.gz` with `simple-ca-lite`.

`X.Y.Z` is the version of the newest `CHANGELOG.md` entry, also for an entry `X.Y.Z-N`, tagged or not,
and the programs report `vX.Y.Z`. A Mac with the .NET SDK builds complete archives for `linux/amd64`,
`linux/arm64`, `darwin/arm64`, `windows/amd64` and `windows/arm64`.

## Debian packages

```sh
make deb                               # for the architecture of the host
make GOARCH=amd64 deb                  # for this one
make deb DEB_IMAGE="$REGISTRY/simple-ca-deb-builder:26.04"    # on a Linux other than Ubuntu
```

`make deb` compiles the programs with the Go of the host and packs them with `dpkg-buildpackage`: that of
the host, an Ubuntu with `dpkg-dev` and `debhelper`, or with `DEB_IMAGE` that of a
[builder image](#builder-images). `ENGINE` runs the image, Apple `container` on a Mac and Docker on Linux
by default. The engine mounts the directory of the package, so it has to be local. On a Mac, `DEB_IMAGE` is
by default the image `simple-ca-deb-builder:26.04` of the registry `REGISTRY`, which has to be in the
environment, and Apple `container` has to be running (`container system start`). `make deb` writes two
packages to `dist/`:

- `simple-ca`, of `src/debian-package/`: `simple-ca_<version>_<arch>.deb` with `simple-ca`,
  `request-cert`, `token-setup`, `request-token`, `simple-ca-wif` and `simple-ca-trust`; its units
  are those of `src/systemd/` with `/usr/bin` paths;
- `simple-ca-lite`, of `src/debian-package-lite/`: `simple-ca-lite_<version>_<arch>.deb`, which
  installs `/usr/bin/simple-ca-lite` and its guide, and has no units and no system user.

The version of both is `X.Y.Z-1` for the newest `CHANGELOG.md` entry `X.Y.Z`, and `X.Y.Z-N` for
an entry `X.Y.Z-N`, whose programs are those of `vX.Y.Z`; while `vX.Y.Z` is not tagged it is
`X.Y.Z~rc-N`, which dpkg orders before `X.Y.Z-N`. The `debian/changelog` is written from that
entry for each build. [systemd](systemd.md#debian-package) describes the installed `simple-ca` package, and
[Simple CA Lite](simple-ca-lite.md#installation) the `simple-ca-lite` package.

## RPM packages

```sh
make rpm                               # for the architecture of the host
make GOARCH=amd64 rpm                  # for this one
make rpm RPM_IMAGE="$REGISTRY/simple-ca-rpm-builder:45"       # on a Linux other than Fedora
```

`make rpm` compiles the programs with the Go of the host and packs them with `rpmbuild`: that of the host,
a Fedora with `rpm-build` and `systemd-rpm-macros`, or with `RPM_IMAGE` that of a
[builder image](#builder-images), which `ENGINE` runs as for the [Debian packages](#debian-packages). On a
Mac, `RPM_IMAGE` is by default the image `simple-ca-rpm-builder:45` of `REGISTRY`. It writes two packages to
`dist/`:

- `simple-ca`, of `src/rpm-package/`: `simple-ca-<version>.<dist>.<arch>.rpm`, with the programs of the
  Debian package `simple-ca`, the units of `src/systemd/` with `/usr/bin` paths, the user of
  `simple-ca.sysusers` and the guide `docs/systemd.md`;
- `simple-ca-lite`, of `src/rpm-package-lite/`: `simple-ca-lite` alone and its guide,
  `docs/simple-ca-lite.md`.

The `%changelog` section is written from the newest `CHANGELOG.md` entry. The version is that of
the [Debian packages](#debian-packages), `X.Y.Z-1` or `X.Y.Z-N`, and `X.Y.Z~rc-N` while `vX.Y.Z`
is not tagged, followed by the distribution tag, such as `.fc45`. The packages are not signed.
[systemd](systemd.md#rpm-package) describes the installed `simple-ca` package, and
[Simple CA Lite](simple-ca-lite.md#installation) the `simple-ca-lite` package.

## Windows installer

```powershell
.\packaging\windows\build-msi.ps1 dist\simple-ca-X.Y.Z-windows-amd64.zip
.\packaging\windows\validate-msi.ps1 dist\simple-ca-X.Y.Z-windows-amd64.msi
```

`build-msi.ps1` writes the installer of a Windows [archive](#release-archives), of `simple-ca` or
`simple-ca-lite`, for `amd64` or `arm64`, next to it, with its name and `.msi`, and removes the older
installers of the program and the architecture there. It runs on Windows alone,
and needs the WiX tool 7.0.1, installed for all users with
`wix-cli-x64.msi` of its [release](https://github.com/wixtoolset/wix/releases/tag/v7.0.1), with its
EULA accepted, see [WiX and its EULA](#wix-and-its-eula); it adds the extensions `WixToolset.Util.wixext` and
`WixToolset.UI.wixext` itself, and writes `LICENSE` as the RTF file of the license page. See
[Windows service](windows-service.md#installer) for what the installer of `simple-ca` does, and
[Simple CA Lite](simple-ca-lite.md#windows-installer) for that of `simple-ca-lite`.

`validate-msi.ps1` validates an installer with WiX and Windows Installer, and fails when it finds errors. The
[workflow on GitHub](#releases-on-github) runs it, and those of the Gitea runner build the installers without it.
A service account without the rights of an administrator typically cannot run the validation.

### WiX and its EULA

**Read this before building the Windows installer.** The official binary releases of WiX 7 are
offered under the [Open Source Maintenance Fee EULA](https://github.com/wixtoolset/wix/blob/main/OSMFEULA.txt):

- WiX 7 does not build until its EULA is accepted. The scripts of this repository do not accept it for you:
  after reading it, accept it yourself with `wix eula accept wix7`, as the user who builds the
  installer, since the acceptance counts only for the user who runs the command.
- The [workflow on GitHub](#releases-on-github) accepts it for the releases of this project, so **a fork that
  runs this workflow accepts it too**.
- The EULA requires a maintenance fee from users who use WiX as part of revenue-generating
  activities and have an annual gross revenue of US$10,000 or more. Whether it applies to you or
  your organization is for you to determine. The license of simple-ca, MIT, does not cover or waive
  it.
- Only building the installer uses WiX. Building and testing the programs, the archives and the
  Debian and RPM packages does not, and neither does installing a released MSI.

The terms are those of the EULA and of the [WiX project](https://docs.firegiant.com/wix/osmf/); this
section is a summary.

## macOS installer

```sh
make dist pkg
```

`make pkg` writes `dist/simple-ca-X.Y.Z-darwin-arm64.pkg` and `dist/simple-ca-lite-X.Y.Z-darwin-arm64.pkg`
from the programs of the macOS [archives](#release-archives) of `dist/` and the files of
`packaging/macos/`, with `pkgbuild` and `productbuild` of macOS, and removes the older installers from
`dist/`. The packages are not signed and need no Apple developer account. See
[launchd](launchd.md#installer-package) for what the installer does.

## Container image

```sh
make image                                # with Apple container on a Mac, else with Docker
make image ENGINE=docker                  # with Docker
make image IMAGE_PLATFORMS=linux/amd64    # for one platform
```

`make image` compiles the programs on the host to `.build/linux-<arch>/` and packs them into the image
`simple-ca:X.Y.Z`, also tagged `simple-ca:latest`, for `linux/amd64` and `linux/arm64`, in the local
image store of the engine. `X.Y.Z` is the version of the newest `CHANGELOG.md` entry. With Apple
[`container`](https://github.com/apple/container), its builder has to be running
(`container builder start`).

`SIMPLE_CA_REGISTRY` in the environment puts the names below a registry, or below each of several
separated by white space. The image is then pushed with the engine that built it:

```sh
export SIMPLE_CA_REGISTRY=registry.example.com
VERSION=X.Y.Z

make image ENGINE=docker
docker image push "$SIMPLE_CA_REGISTRY/simple-ca:$VERSION"
docker image push "$SIMPLE_CA_REGISTRY/simple-ca:latest"
```

With Apple `container` the push is `container image push`. [Docker](docker.md) describes the image and
how to run it.

## Builder images

Two images hold the tools of the packages and of their repositories, each with a script
`build-repo.sh` that builds the repository:

- `simple-ca-deb-builder`, of `deb-builder/`: an Ubuntu 26.04 image with `dpkg-buildpackage`,
  `debhelper`, the binutils of amd64 and arm64, `apt-ftparchive` and gpg, which `make deb` runs as
  `DEB_IMAGE` and `make apt` as `APT_IMAGE`;
- `simple-ca-rpm-builder`, of `rpm-builder/`: a Fedora 45 image with `rpmbuild`, the systemd macros,
  `rpmsign`, `createrepo_c` and gpg, which `make rpm` runs as `RPM_IMAGE` and `make dnf` as `DNF_IMAGE`.

They take the version of their base image as `IMAGE_VERSION`, which also tags them. Both are built for
both architectures and pushed to `REGISTRY`, a registry of builder images:

```sh
REGISTRY=registry.example.com

docker buildx build --platform linux/amd64,linux/arm64 --build-arg IMAGE_VERSION=26.04 \
  -t "$REGISTRY/simple-ca-deb-builder:26.04" deb-builder
docker buildx build --platform linux/amd64,linux/arm64 --build-arg IMAGE_VERSION=45 \
  -t "$REGISTRY/simple-ca-rpm-builder:45" rpm-builder
docker image push "$REGISTRY/simple-ca-deb-builder:26.04"
docker image push "$REGISTRY/simple-ca-rpm-builder:45"
```

Docker holds an image of two platforms in the containerd image store.

The [releases on GitHub](#releases-on-github) take them from `SIMPLE_CA_REGISTRY`, the registry of the
[container image](#container-image), to which the finished images are copied:

```sh
docker buildx imagetools create -t "$SIMPLE_CA_REGISTRY/simple-ca-deb-builder:26.04" \
  "$REGISTRY/simple-ca-deb-builder:26.04"
docker buildx imagetools create -t "$SIMPLE_CA_REGISTRY/simple-ca-rpm-builder:45" \
  "$REGISTRY/simple-ca-rpm-builder:45"
```

## Local build

The workflow `gitea-workflows/build-local.yml` builds the files for the type of the machine. The
[Gitea runner](https://gitea.com/gitea/runner) runs it on the machine itself, without a Gitea server, and
the scripts write the files to `dist/`:

```sh
gitea-workflows/build.sh               # on a Mac or on Linux
```

```powershell
.\gitea-workflows\build.ps1            # on Windows
```

| Files, of `simple-ca` and `simple-ca-lite` | Mac | Linux | Windows |
| --- | --- | --- | --- |
| Archives for Linux, `amd64` and `arm64` | yes | yes | |
| Archives for Windows, `amd64` and `arm64` | yes | yes | yes |
| Archives and installers for macOS | yes | | |
| Debian and RPM packages, `amd64` and `arm64` | yes | yes | |
| Windows installers, `amd64` and `arm64` | | | yes |
| Container image, in the image store of the engine | yes | yes | |

A Mac and a Windows machine together build all of them. The build fails when a tool is missing:

| Machine | Tools |
| --- | --- |
| Mac or Linux | Git, Go, GNU Make, `zip`, the .NET SDK 10 or newer, and `REGISTRY` in the environment, the registry of the [builder images](#builder-images) |
| Mac, also | Xcode, and Apple `container` with its builder, both running |
| Linux, also | a Docker engine on the machine itself, with buildx and the containerd image store |
| Windows | Git, Go, the .NET SDK 10 or newer, and WiX, see [WiX and its EULA](#wix-and-its-eula) |

The runner is `gitea-runner` on the `PATH`, and `C:\gitea-runner\gitea-runner.exe` on Windows. `build.sh` needs
`unzip`. The runner copies the checkout without the files that Git ignores, such as a `go.work`.

## Build on a Gitea server

The workflow `.gitea/workflows/linux-packages.yml` builds the Debian and RPM packages, for `amd64` and
`arm64`, on a Gitea server. It is started by hand on the page "Actions" of the repository, which
lists the workflows of the default branch, for a tag or a branch that holds the workflow:

- the packages of a tag `vX.Y.Z` are published in the Debian and the RPM registry of the owner of the
  repository, which Gitea signs;
- those of a branch are the download `simple-ca-linux-packages-COMMIT` of the run. While the newest
  `CHANGELOG.md` entry has no tag, they are release candidates, `X.Y.Z~rc-N`.

The job needs a runner with the label `ubuntu-latest`, which runs it in a container with access to the
Docker engine, and these settings of the repository, under Settings, Actions:

| Setting | Value |
| --- | --- |
| variable `REGISTRY` | the registry of the [builder images](#builder-images) |
| variable `PACKAGES_USER` | the user of the token |
| secret `PACKAGES_TOKEN` | a personal access token of this user with the permission to write packages, for the owner of the repository |

The packages of a version take about 100 MB. A cleanup rule for each of the two package types, in the package
settings of the owner, limits how many versions Gitea keeps. Gitea refuses a package that it has already, so a
tag is published again only after its packages are deleted there.

A machine installs the packages of the registries with its package manager. On Debian and Ubuntu:

```sh
PACKAGES=https://gitea.example.com/api/packages/OWNER

sudo curl -o /etc/apt/keyrings/gitea-simple-ca.asc "$PACKAGES/debian/repository.key"
echo "deb [signed-by=/etc/apt/keyrings/gitea-simple-ca.asc] $PACKAGES/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/gitea-simple-ca.list
sudo apt update
sudo apt install simple-ca
```

On Fedora:

```sh
PACKAGES=https://gitea.example.com/api/packages/OWNER

sudo dnf config-manager addrepo --from-repofile="$PACKAGES/rpm.repo"
sudo dnf install simple-ca
```

### Container image on a Gitea server

The workflow `.gitea/workflows/container-image.yml` builds the [container image](#container-image) for `amd64`
and `arm64` in one job. It is started by hand like that of the packages, for a tag or a branch:

- the image of a tag `vX.Y.Z` is pushed as `simple-ca:X.Y.Z` and `simple-ca:latest` to the registry of the
  variable `SIMPLE_CA_REGISTRY` of the repository, which takes it without a login;
- that of a branch stays in the image store of the runner's Docker engine, under the same names.

The job needs a runner with the label `ubuntu-latest` as above, whose Docker engine has the containerd image
store. A run for a tag moves `latest` to the version of this tag.

## Releases on GitHub

A tag `vX.Y.Z` or `vX.Y.Z-N` pushed to GitHub, as `./release.py --push` does, starts the workflow
`.github/workflows/build.yml`. A tag of a pre-release, such as `vX.Y.Z-rc.1`, does not start it. The workflow
checks that the tag is on `main` and is the newest `CHANGELOG.md` entry, and runs `gofmt` and `go vet`, but not
the tests. It then builds these files of `simple-ca` and `simple-ca-lite`:

- the archives for Linux and Windows, `amd64` and `arm64`, and for macOS, `arm64`;
- the Debian and RPM packages for `amd64` and `arm64`;
- the installers for Windows, `amd64` and `arm64`, which it validates, and for macOS.

They become the release `vX.Y.Z`, with the message of the tag as its text. When the release exists, as for a tag
`vX.Y.Z-N` or a workflow run again, only the files that it does not have are added, and none is replaced.

The packages are built in the [builder images](#builder-images) of the registry named by the variable
`SIMPLE_CA_REGISTRY` of the repository, under Settings, Secrets and variables, Actions. GitHub pulls them without a
login, so they are public there.

## apt and dnf repositories

```sh
make apt
make dnf
```

They build the signed repositories that the [site](#site) holds, `make apt` the flat apt repository `apt/` and
`make dnf` the dnf repository `dnf/`, and replace what is there. They take the
[Debian packages](#debian-packages) and the [RPM packages](#rpm-packages) of the version from `dist/`, of each
architecture that is there.

Each runs in a container of the [builder image](#builder-images) of its packages. `ENGINE` runs the image, as
for the packages, and mounts the directory of the repository, so it has to be local. The variables are
read from the environment:

| Variable | Value |
| --- | --- |
| `REGISTRY` | the registry of the builder images; `APT_IMAGE` and `DNF_IMAGE` name other images |
| `SIMPLE_CA_GPG_KEY_FILE` | the file of the armored secret key, as `gpg --export-secret-keys --armor` writes it |
| `SIMPLE_CA_GPG_PASSPHRASE_FILE` | the file of its passphrase, for a key that has one |

`deb-builder/build-repo.sh` runs `apt-ftparchive` for `Packages`, `Packages.gz` and
`Release`, and signs `Release` with gpg as `InRelease` and `Release.gpg`. `rpm-builder/build-repo.sh` signs
the packages of the repository with `rpmsign`, while those of `dist/` stay as they are, runs `createrepo_c` for
`repodata/`, and signs `repodata/repomd.xml` with gpg as `repomd.xml.asc`. Both export the public key
as `key.asc`. The copies of the two key files in `.build/` are removed at the end, also when a command fails.

### Signing key

A signing key is made once with gpg, in the keyring of the user, and exported to the key file;
`umask 077` keeps the files readable by their owner alone. `default default never` makes a
primary key and a subkey of gpg's default algorithms that do not expire. A key without a
passphrase:

```sh
SIMPLE_CA_GPG_KEY_UID='simple-ca packages <packages@example.com>'
SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/package-signing-key.asc

mkdir -p "$(dirname "$SIMPLE_CA_GPG_KEY_FILE")"
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "$SIMPLE_CA_GPG_KEY_UID" default default never
(umask 077 && gpg --armor --output "$SIMPLE_CA_GPG_KEY_FILE" \
  --export-secret-keys "$SIMPLE_CA_GPG_KEY_UID")
```

A key with a passphrase, a random one in a file of its own, which gpg reads its first line of:

```sh
SIMPLE_CA_GPG_KEY_UID='simple-ca packages <packages@example.com>'
SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/package-signing-key.asc
SIMPLE_CA_GPG_PASSPHRASE_FILE=$HOME/.config/simple-ca/package-signing-key.pass

mkdir -p "$(dirname "$SIMPLE_CA_GPG_KEY_FILE")"
(umask 077 && openssl rand -base64 32 > "$SIMPLE_CA_GPG_PASSPHRASE_FILE")
gpg --batch --pinentry-mode loopback --passphrase-file "$SIMPLE_CA_GPG_PASSPHRASE_FILE" \
  --quick-generate-key "$SIMPLE_CA_GPG_KEY_UID" default default never
(umask 077 && gpg --batch --pinentry-mode loopback \
  --passphrase-file "$SIMPLE_CA_GPG_PASSPHRASE_FILE" --armor --output "$SIMPLE_CA_GPG_KEY_FILE" \
  --export-secret-keys "$SIMPLE_CA_GPG_KEY_UID")
```

The same key signs both repositories and every later build, so the clients that trust its `key.asc` keep
trusting them.

## Site

```sh
make site                 # for simple-ca serve --site
make site STANDALONE=1    # for a web server of its own
```

`make site` writes the [site](serve.md#site) to `site/`, which it replaces. It holds the pages of the guides,
and these parts when they are there:

- the archives, installers and packages of the version in `dist/`, as downloads, with a sum file for each,
  `NAME.sha256`, holding the line `sha256sum` writes for it;
- the [apt and dnf repositories](#apt-and-dnf-repositories) of `apt/` and `dnf/`, which have to be of the same
  version.

With `STANDALONE=1`, every link of the pages is relative and the landing page is `site/index.html`. The scripts
the pages load, Tailwind CSS and those of `src/assets/webui/`, are copied to `site/assets/`.

The program `tools/site` writes the pages, with `--serve` for `simple-ca serve`.
With `--serve`, the links start at `/`, there is no landing page, and the pages link to the index page
of `serve` as "All CAs".

`tools/site` is a Go program of its own module, with its own `go.mod`, so the
module of `src/` does not depend on its Markdown library,
[goldmark](https://github.com/yuin/goldmark). It compiles each guide of `docs/` to a page of
`docs/` of the site, as `docs/usage.md` to `docs/usage.html`, and writes the page of the first guide of
the menu again as `docs/index.html`; it writes `downloads/index.html` from the sum files of
`downloads/`, `apt/index.html` from `apt/Packages`, `dnf/index.html` from the `.rpm` files of `dnf/`, when they
are there, and the landing page, with a button for each of the three that the site has. The pages take
the theme and the footer of `src/templates/theme.html`, as the pages of `serve` do. The title of a
guide is `title:` of its front matter. A link to another guide becomes a link to its page, and a
relative link leaving `docs/` one to the file on GitHub. Each guide has the menu of the guides and
the outline of its h2 and h3 headings. The menu is the list under `## Documentation` of
`README.md`: its links to guides, in their order, labelled with their text; a link outside
`docs/`, as `MIGRATIONS.md`, is left out, and the guides of a subdirectory, as
`docs/workload-identity/`, are listed by title under the guide of its name, as its "Overview". It
fails, naming the file and the line, on a guide without a title, on a relative link to a file, a
guide or a heading that does not exist, on a guide the README list does not reach and on a README
link to a guide that does not exist, and then writes no guide. A new guide is therefore added to
the list of the README.

Its tests run in `tools/site`:

```sh
cd tools/site
GOWORK=off go test ./...
```

## Releasing

`CHANGELOG.md` holds every release, newest first: a
`## x.y.z` heading, a summary paragraph between blank lines, and the changes as a list. The summary
is the commit message of the release, its lines joined with single spaces, so it may be wrapped at
100 columns. An entry is released once its tag `vx.y.z` exists, or a commit on `dev` has its
summary as the message; the newest entry not yet released collects the changes made since the
last release.

`./changelog.py` writes the entries:

```sh
VERSION=1.4.1
SUMMARY='fix: the export page saves the chosen date range.'
ITEM='The date range of the export page is kept when the export starts.'

./changelog.py --add-entry "$VERSION" --summary "$SUMMARY" --item "$ITEM"
./changelog.py --modify-entry --summary "$SUMMARY" --item "$ITEM"
./changelog.py --modify-entry --version "$VERSION" --summary "$SUMMARY" --item "$ITEM"
```

`--add-entry` adds an entry above the newest one, which has to be released. `--modify-entry`
replaces the newest entry, which must not be released, so it takes the whole summary and every item,
and `--version` gives it another version. `--item` is repeated for further changes, a value starting
with `-` is given as `--item=VALUE`, and `-n` prints the entry instead of writing it.

`./release.py`, run on `dev`, releases the newest entry, without pushing anything: it commits
everything with the entry's summary as the message, leaving the heading without a date, and makes the lightweight tag `vx.y.z` of a
local release on `dev`. Releases made this way stay on the machine, tagged for the builds of a
local instance; each next one needs a new entry, with a new version. A release that commits the
entry also sets the version in `claude/.claude-plugin/plugin.json`, the manifest of the Claude Code
plugin, to the version of the entry.

`./release.py --push` publishes the newest entry on the git remote `origin`:

1. commits everything with the entry's summary as the message, when the entry is not released
   yet;
2. makes the annotated tag `vx.y.z` of a public release, in place of the lightweight tag of a
   local release, unless an earlier `--push` made it; its message
   is the entry followed by the entries released since the last annotated tag,
   local releases included, each under its own heading;
3. fast-forwards `main` to `dev`;
4. pushes `dev`, `main` and the tag in one atomic push to `origin`.

`./release.py --no-tag` makes an internal release without a tag: it commits the entry as
`./release.py` does, and with `--push` it pushes `dev` alone, so `main` stays at the last tagged
release. The entry goes into the notes of the next annotated tag.

```sh
./release.py                  # release and tag the newest CHANGELOG.md entry, but push nothing
./release.py --push           # publish the newest CHANGELOG.md entry on origin
./release.py --no-tag --push  # push it to origin as an internal release, on dev alone
./release.py -n --push        # print the commands instead of running them
```

It runs on `dev` only. It refuses to commit changes for a released entry, and to publish an entry
whose tag is on `origin`; the next change needs a new entry.

An entry `x.y.z-rc.1`, or with another pre-release, is released as `x.y.z` is. An entry `x.y.z-N`, `N`
from 2, is a later release of the same code with changes to the documentation or the packaging alone,
released and tagged `vx.y.z-N` as `x.y.z` is.
