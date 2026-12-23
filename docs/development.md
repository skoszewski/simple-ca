---
title: Development
---

## Layout

The Go module, `github.com/skoszewski/simple-ca/src`, is `src/`, with everything the programs
embed, the systemd units and the Debian and RPM package sources; it is the build context of
`src/Dockerfile.test`, and its copy that of the Debian and RPM packages, which need no ignore file.
The build context of the image `simple-ca` is `.build/`, with the compiled programs.

With a `go.work` in the root of the checkout, which `.gitignore` leaves out, the development builds,
`build`, `trust`, `test` and `check`, use its modules, such as a checkout of `simple-storage` beside
this one. The release builds, `dist`, `deb`, `rpm` and `publish`, use the versions of `go.mod`
alone.

`./build.py` needs Python 3.9 or later and Go; the tests need `openssl` on the `PATH`. It parses
the command line and runs the action, a module of `lib/`. It writes the executables to `bin/`, and
the intermediate files of a build, such as the directories the archives are packed from, to
`.build/`; `.gitignore` leaves both out. The builds in Docker, of the packages and of
`src/Dockerfile.test`, keep their temporary files in a tmpfs on `/tmp`, and the release
workflow packs the archives in the temporary directory of its runner, `$RUNNER_TEMP`; only local
builds of `build.py` use `.build/`.

The Debian and RPM packages, of `deb`, `rpm`, `dist --dpkg`, `dist --rpm` and `publish
--binaries`, are built with the local engine: Apple
[`container`](https://github.com/apple/container) on a Mac that has its CLI, whose builder has to
be running (`container builder start`), else Docker. `--context CONTEXT` builds them with Docker in
that context.

`--apple` makes every action that uses Docker use Apple `container` in its place: `docker build`,
`docker push`, `docker prune`, `quick`, `apt`, `setup`, `publish`, and `test` and `check`, whose tests it runs
in the image of `src/Dockerfile.test`. `deb`, `rpm` and `dist` take it too and then never use Docker.
The two engines have separate image stores, so `docker push --apple` pushes what `docker build
--apple` built. The actions that build an image need the running builder. `--apple` and `--context`
exclude each other.

The actions that run Docker, `setup`, `apt`, `docker`, `quick`, `test --docker` and the packages built with
it, use the Docker context that `docker` selects, and `--context CONTEXT` forces another one:
`build.py` sets `DOCKER_CONTEXT` for its `docker` and `docker buildx` commands, which overrides
`DOCKER_HOST` and the context of `docker context use`.

The actions have a section each:

- [Builder image](#builder-image): `setup`;
- [Programs](#programs): `build`, `quick`, `test`, `check` and `clean`;
- [simple-ca-trust](#simple-ca-trust): `trust`;
- [Debian packages](#debian-packages): `deb`;
- [RPM packages](#rpm-packages): `rpm`;
- [apt repository](#apt-repository): `apt`;
- [Container image](#container-image): `docker build` and `docker push`;
- [Internal releases](#internal-releases): `dist`;
- [Site](#site): `site`.

[Image workflows](#image-workflows) has the commands that build the image and the site of an
internal and of a public release, [Release workflow](#release-workflow) describes what the tags build, and
[Releasing](#releasing) `./release.py`.

## Builder image

```sh
./build.py setup              # build the builder images
./build.py setup --push --registry "$REGISTRY"   # the same, pushing those of the packages
```

`apt`, `deb`, `rpm`, `dist` and `publish` build a builder image that the image store lacks.
`./build.py setup` builds all of them, anew each time it runs:

- `simple-ca-builder`, of `simple-ca-builder/Dockerfile`, built with `docker`, or with
  `--apple` with Apple `container`: an Ubuntu 26.04 image with `apt-ftparchive`, gpg and
  `simple-ca-builder/build-repo.sh`, which [apt](#apt-repository) runs;
- `simple-ca-deb-builder`, of `deb-builder/Dockerfile`: an Ubuntu 26.04 image with
  `dpkg-buildpackage`, `debhelper` and the binutils of amd64 and arm64, in which the
  [Debian packages](#debian-packages) are packed;
- `simple-ca-rpm-builder`, of `rpm-builder/Dockerfile`: a Fedora 45 image with `rpmbuild`, in which
  the [RPM packages](#rpm-packages) are packed.

The label `org.opencontainers.image.version` of each names the version of the newest `CHANGELOG.md`
entry it was built at, and `org.opencontainers.image.title` the image, as those of the
[image of simple-ca](docker.md) do.

Each of the two images of the packages is one image of `linux/amd64` and `linux/arm64`, built with
the [engine of the packages](#layout) and tagged with the version of its base image,
`simple-ca-deb-builder:26.04` and `simple-ca-rpm-builder:45`, which its `Dockerfile` takes as
`IMAGE_VERSION`. With an architecture named as `linux/ARCH` it is built for that one and that of the
engine alone. The variable `SIMPLE_CA_BUILD_NATIVE_ONLY`, set to any value, limits `setup`, the packages of
`deb`, `rpm`, `dist` and `publish` and the image of `docker build` and `publish` to the architecture of the engine, so that nothing is emulated;
another architecture named on the command line is then refused. Docker holds an image of two platforms in the containerd image store. A registry, of `--registry` or else the
variable `REGISTRY`, is an optional cache of these two, the first one when there are several:
`setup --push` pushes them to it, and `deb`, `rpm` and `dist` pull from it an image that the image
store lacks, building it when the pull fails. Without a registry nothing of them is pulled or
pushed. `publish`, whose `--registry` is that of the image `simple-ca`, takes the cache from
`REGISTRY` alone.

## Image workflows

The commands that build the image and the site of a release, in order. An internal release is
committed by `./release.py --no-tag` and has no tag, so the workflow builds nothing and the
archives and packages come from the local `./build.py dist`. A public release is made by
`./release.py --push`: its tag `vX.Y.Z` makes the GitHub workflow build the archives and the
Debian and RPM packages and publish them as a release (see [Release workflow](#release-workflow) and
[Releasing](#releasing)). `./build.py docker build` builds the image, `./build.py docker push`
puts it in a registry, and `./build.py site` writes the site.

The site with the binaries also needs a [signing key](#signing-key) for its apt repository; a key
without a passphrase omits `--passphrase-file`.

### Internal release of simple-ca

```sh
SIMPLE_CA_REGISTRY=registry.example.com

./release.py --no-tag
./build.py docker build
./build.py docker push --registry "$SIMPLE_CA_REGISTRY"
```

### Internal release of the site

`dist` builds the archives of every platform and the Debian and RPM packages, `apt` the repository
of the Debian packages, and `site --binaries` takes both from `dist/` and `apt/` and writes the site to
`site/`, with `--serve` for `simple-ca serve --site`; `site` alone writes the guides alone and
needs neither. On macOS `dist` builds every platform; on another host it
skips the `simple-ca-trust` it cannot build (see [Internal releases](#internal-releases)).

```sh
export SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/apt-signing-key.asc
export SIMPLE_CA_GPG_PASSPHRASE_FILE=$HOME/.config/simple-ca/apt-signing-key.pass

./release.py --no-tag
./build.py dist --all --dpkg --rpm
./build.py apt --key "$SIMPLE_CA_GPG_KEY_FILE" --passphrase-file "$SIMPLE_CA_GPG_PASSPHRASE_FILE"
./build.py site --binaries
```

`./build.py publish` runs `site` and `docker build` in turn, with their options: `--serve` and
`--binaries` of `site`, and `--registry` and the platforms of `docker build`. With
`--binaries` it runs `dist --all --dpkg --rpm` and `apt` before them, with `--key` and
`--passphrase-file` of `apt`, which also come from `SIMPLE_CA_GPG_KEY_FILE` and
`SIMPLE_CA_GPG_PASSPHRASE_FILE`; without it, it needs no signing key. `--download`, which needs
`--binaries`, takes `latest`, `current` or a version and has `dist` download every file of that
GitHub release instead of building (see
[Public release of the site](#public-release-of-the-site)). With `--push`, `publish` then runs
`docker push`:

```sh
SIMPLE_CA_REGISTRY=registry.example.com

./release.py --no-tag
./build.py publish --registry "$SIMPLE_CA_REGISTRY" --push --binaries
```

The archives of every platform are built on the host, and the Debian and RPM packages for amd64
and arm64 with the [engine of the packages](#layout).

### Public release of simple-ca

```sh
SIMPLE_CA_REGISTRY=registry.example.com

./release.py --push
./build.py docker build
./build.py docker push --registry "$SIMPLE_CA_REGISTRY"
```

### Public release of the site

The GitHub workflow must have published the release before `dist` runs. `dist --download current`
downloads the archives, the installers and the packages of every platform from that release and builds nothing,
so any host does it.

```sh
SIMPLE_CA_REGISTRY=registry.example.com
export SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/apt-signing-key.asc
export SIMPLE_CA_GPG_PASSPHRASE_FILE=$HOME/.config/simple-ca/apt-signing-key.pass

./release.py --push
# wait until the release workflow has published the release on GitHub
./build.py publish --registry "$SIMPLE_CA_REGISTRY" --push --binaries --download current
```

## Programs

```sh
./build.py                    # build simple-ca, request-cert, token-setup, request-token,
                               # simple-ca-wif and simple-ca-lite for the host, and
                               # simple-ca-trust on Linux
./build.py build linux/arm64  # build simple-ca-linux-arm64, request-cert-linux-arm64,
                               # token-setup-linux-arm64, request-token-linux-arm64,
                               # simple-ca-wif-linux-arm64, simple-ca-lite-linux-arm64
                               # and simple-ca-trust-linux-arm64
./build.py quick              # build the same programs to .build/linux-amd64/ and
                               # .build/linux-arm64/, and pack the container image for both
                               # from them with Docker
./build.py quick --apple      # the same with Apple container
./build.py migrations all     # build the programs of migrations/ to migrations/bin/
./build.py migrations 1.42.0  # build migrations/bin/simple-ca-migration-1.42.0
./build.py migrations 1.42.0 linux/amd64
                               # build migrations/bin/simple-ca-migration-1.42.0-linux-amd64
./build.py test               # run the tests
./build.py test --docker      # run the tests in the image of src/Dockerfile.test
./build.py test --apple       # the same with Apple container
./build.py check              # check formatting, vet and run the tests
./build.py check --docker     # check formatting and vet, and run the tests in Docker
./build.py clean bin dist     # empty bin/, migrations/bin/ and dist/
./build.py clean all          # empty bin/, .build/, dist/, apt/, site/ and the build
                               # directories of trust/macos and trust/windows
```

`quick` compiles the seven programs for Linux on amd64 and arm64 with the Go of the host, as a release
build with the modules of `go.mod` alone, to `.build/linux-<arch>/`, under their plain names. It then
packs them into the image that [`docker build`](#container-image) builds, with the same tags and
labels; `docker build` compiles only the five programs of the image. It takes `--apple`,
`--context` and `--registry` of `docker build`.

`migrations` builds `migrations/VERSION/main.go`, a program of the module of `migrations/`, outside
that of `src/`, on the Go standard library and `migrations/lib`, which holds what the programs
share, to `migrations/bin/simple-ca-migration-VERSION` for the host, or for a platform named after
the version to `migrations/bin/simple-ca-migration-VERSION-<goos>-<goarch>`, with `.exe` on Windows;
`check` checks the formatting of the migrations and vets them, and `test` leaves them out.

`clean` needs at least one scope: `bin` (`bin/` and `migrations/bin/`), `build` (`.build/`), `dist`, `apt`, `site`, `trust`
(the build directories of `trust/macos` and `trust/windows` and the generated
`trust/windows/simple-ca-trust.csproj`), or `all` for every one, which takes no other scope. It
removes everything in the directories of a scope and keeps the directories.

The actions that take a platform refuse `darwin/amd64`; macOS is built for `darwin/arm64`.

`test` and `check` run the Go commands without any variable whose name starts with `SIMPLE_CA_`,
so that the variables of the shell, such as `SIMPLE_CA_DIR` or `SIMPLE_CA_KEY_PASSWORD_FILE`,
never reach a test. With `--docker`, the tests run on Linux in the image of `src/Dockerfile.test`
as the user 1000, in the Docker context that `docker` selects or that `--context CONTEXT` names, and
with `--apple` in the same image with Apple `container`;
they take no platform, and nothing of the environment of the shell reaches them. `check` with either
option still checks the guides, the formatting and `go vet` on the host.

Every action of `./build.py` prints each step it takes on stderr, such as
`Building dist/simple-ca-1.7.0-linux-amd64.tar.gz...`, and the files it writes on stdout. A
refused command line prints the usage, then its reason, and exits with 2, and a failed command
names the command and its exit status.

While the newest `CHANGELOG.md` entry is not tagged, `build`, and `trust` for `linux/*`, build
the Go programs as its release candidate: `simple-ca --version` prints
`simple-ca version v1.7.0-rc` for an open `1.7.0` entry. Once the entry is tagged, they are
given the version `git describe --tags --dirty` names from the newest `v` tag, such as `v1.7.0`
at the tag, `v1.7.0-2-g1a2b3c4` two commits later, with `-dirty` for uncommitted changes; without
git they report `dev`. The release workflow builds with the tag. The Windows version of `simple-ca-trust` reports `dev`, or
`$InformationalVersion`, and the macOS version the version in
`trust/macos/Sources/simple-ca-trust/Version.swift`; the release workflow sets both to the tag.
The file version of the Windows programs, which Windows Installer compares in an upgrade, is always
the version of the newest `CHANGELOG.md` entry. For the Go programs, the builds write it with
`goversioninfo`, which `go run` downloads, and `packaging/windows/versioninfo.json` to a `.syso` file
in the package of the program, and remove the file after the build.

## simple-ca-trust

```sh
./build.py trust              # build simple-ca-trust for the host with its own toolchain
./build.py trust darwin/arm64 # build simple-ca-trust-darwin-arm64, on macOS only
./build.py trust --self-contained windows/arm64
                               # build simple-ca-trust-windows-arm64.exe carrying the .NET runtime
```

`simple-ca-trust` is the Go program of `src/cmd/simple-ca-trust/` on Linux, which `build` builds
with the rest, and on macOS and Windows a program of the platform's own toolset, which only
`./build.py trust` builds, for the host or for the platform named: the Go program for `linux/*`
on any host; Swift 6.4 or later from the package in `trust/macos/` for `darwin/arm64` on macOS
only; and the .NET 10 SDK from `trust/windows/` for `windows/*` on any host, published as a
single `simple-ca-trust.exe` that runs on the .NET 10 runtime installed on the machine, or
carries it with `--self-contained`. `build.py` writes the project file of the Windows version,
`trust/windows/simple-ca-trust.csproj`, which is not in the repository, for each build. A
platform the host cannot build for is skipped with a note. [Trust stores](trust.md) has the
commands for building it by hand.

## Debian packages

```sh
./build.py deb                # build the Debian packages for amd64 and arm64
./build.py deb linux/arm64    # the same for one architecture, linux/amd64 or linux/arm64
./build.py deb --context CONTEXT   # with Docker in this context
```

`./build.py deb` compiles the programs on the host, which needs Go, and packs them with the
[engine of the packages](#layout) by `dpkg-buildpackage` in the
[builder image](#builder-image) `simple-ca-deb-builder` of the architecture of the engine, so that
no architecture is emulated. It writes two packages for each architecture to `dist/`:

- `simple-ca`, of `src/debian-package/`: `simple-ca_<version>_<arch>.deb` with `simple-ca`,
  `request-cert`, `token-setup`, `request-token`, `simple-ca-wif` and `simple-ca-trust`; its units
  are those of `src/systemd/` with `/usr/bin` paths;
- `simple-ca-lite`, of `src/debian-package-lite/`: `simple-ca-lite_<version>_<arch>.deb`, which
  installs `/usr/bin/simple-ca-lite` and its guide, and has no units and no system user.

`build.py` puts `src/`, the guide, `docs/systemd.md` or `docs/simple-ca-lite.md`, the compiled
programs and the `debian/changelog` of the package into one directory of `.build/`, the build
context.

The version of both is `X.Y.Z-1` for the newest `CHANGELOG.md` entry `X.Y.Z`, and `X.Y.Z-N` for
an entry `X.Y.Z-N`, whose programs are those of `vX.Y.Z`; while `vX.Y.Z` is not tagged it is
`X.Y.Z~rc-N`, which dpkg orders before `X.Y.Z-N`. The `debian/changelog` is written from that
entry for each build. [systemd](systemd.md#debian-package) describes the installed `simple-ca` package, and
[Simple CA Lite](simple-ca-lite.md#installation) the `simple-ca-lite` package.

## RPM packages

```sh
./build.py rpm                # build the RPM packages for x86_64 and aarch64
./build.py rpm linux/arm64    # the same for one architecture, linux/amd64 or linux/arm64
./build.py rpm --context CONTEXT   # with Docker in this context
```

`./build.py rpm` compiles the programs on the host, which needs Go, and packs them with the
[engine of the packages](#layout), by `rpmbuild` in the [builder image](#builder-image)
`simple-ca-rpm-builder`, on the platform of each architecture. It writes two packages for each architecture to
`dist/`:

- `simple-ca`, of `src/rpm-package/`: its `Dockerfile` takes the programs of the Debian package
  `simple-ca` and runs `rpmbuild` with `simple-ca.spec`, which writes
  `simple-ca-<version>.<dist>.<arch>.rpm`, with the units of `src/systemd/` with `/usr/bin` paths,
  the user of `simple-ca.sysusers` and the guide `docs/systemd.md`;
- `simple-ca-lite`, of `src/rpm-package-lite/`: `simple-ca-lite` alone and its guide,
  `docs/simple-ca-lite.md`.

`build.py` puts `src/`, the guide, `LICENSE` and the `%changelog` section, written from the newest
`CHANGELOG.md` entry, into one directory of `.build/`, the build context. The version is that of
the [Debian packages](#debian-packages), `X.Y.Z-1` or `X.Y.Z-N`, and `X.Y.Z~rc-N` while `vX.Y.Z`
is not tagged, followed by the distribution tag, such as `.fc45`. The packages are built and tested
on Fedora, x86_64 and aarch64, and are not signed.
[systemd](systemd.md#rpm-package) describes the installed `simple-ca` package, and
[Simple CA Lite](simple-ca-lite.md#installation) the `simple-ca-lite` package.

## apt repository

```sh
export SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/apt-signing-key.asc
export SIMPLE_CA_GPG_PASSPHRASE_FILE=$HOME/.config/simple-ca/apt-signing-key.pass
SOURCE=dist
DEST=apt

./build.py apt "$SOURCE" "$DEST"
```

`./build.py apt` builds the flat apt repository that [`./build.py site`](#site) puts in the site
(see [serve](serve.md#site)) from the Debian packages of the newest `CHANGELOG.md` entry in
`SOURCE`, `dist/` by default, named as [`./build.py deb`](#debian-packages) names them,
`X.Y.Z-N` or `X.Y.Z~rc-N`; packages of other versions in `SOURCE` are left out.

A container of the [builder image](#builder-image) `simple-ca-builder` builds it:
`simple-ca-builder/build-repo.sh` runs `apt-ftparchive` for `Packages`, `Packages.gz` and
`Release`, signs `Release` with gpg as `InRelease` and `Release.gpg`, and exports the public key
as `key.asc`. `--key` names the armored
secret key, as `gpg --export-secret-keys --armor` writes it, `SIMPLE_CA_GPG_KEY_FILE` by
default, and `--passphrase-file` a file holding its passphrase, when it has one,
`SIMPLE_CA_GPG_PASSPHRASE_FILE` by default. The variables are read from the environment, so the
shell exports them. With neither the option nor the variable for the key, `apt` is refused with
that reason.

The packages and both files are copied into a container of the image with `docker cp`, the
packages to `/repo` and the files to `/run/secrets`, as `gpg_key` and `gpg_passphrase`, so that a
remote Docker engine builds the repository too. The files are in no layer of the image, and the
repository is copied back from `/repo`, owned by the user running `apt`. The container and the
copies of the files in `.build/` are removed when `apt` ends, also when it fails. With `--apple`, the
copies in `.build/` are mounted into a container of Apple `container` instead, the files read-only.

`apt` replaces `DEST` with the repository: the `.deb` files and those six files. `DEST` is `apt/`
in the root of the checkout by default, which `.gitignore` leaves out. A `DEST` that is `SOURCE`,
or that is not empty and holds no `Release`, is refused, so no other directory is replaced.

### Signing key

A signing key is made once with gpg, in the keyring of the user, and exported to the key file;
`umask 077` keeps the files readable by their owner alone. `default default never` makes a
primary key and a subkey of gpg's default algorithms that do not expire. A key without a
passphrase:

```sh
SIMPLE_CA_GPG_KEY_UID='simple-ca apt repository <apt@example.com>'
export SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/apt-signing-key.asc

mkdir -p "$(dirname "$SIMPLE_CA_GPG_KEY_FILE")"
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "$SIMPLE_CA_GPG_KEY_UID" default default never
(umask 077 && gpg --armor --output "$SIMPLE_CA_GPG_KEY_FILE" \
  --export-secret-keys "$SIMPLE_CA_GPG_KEY_UID")

./build.py deb
./build.py apt --key "$SIMPLE_CA_GPG_KEY_FILE"
```

A key with a passphrase, a random one in a file of its own, which gpg reads its first line of:

```sh
SIMPLE_CA_GPG_KEY_UID='simple-ca apt repository <apt@example.com>'
export SIMPLE_CA_GPG_KEY_FILE=$HOME/.config/simple-ca/apt-signing-key.asc
export SIMPLE_CA_GPG_PASSPHRASE_FILE=$HOME/.config/simple-ca/apt-signing-key.pass

mkdir -p "$(dirname "$SIMPLE_CA_GPG_KEY_FILE")"
(umask 077 && openssl rand -base64 32 > "$SIMPLE_CA_GPG_PASSPHRASE_FILE")
gpg --batch --pinentry-mode loopback --passphrase-file "$SIMPLE_CA_GPG_PASSPHRASE_FILE" \
  --quick-generate-key "$SIMPLE_CA_GPG_KEY_UID" default default never
(umask 077 && gpg --batch --pinentry-mode loopback \
  --passphrase-file "$SIMPLE_CA_GPG_PASSPHRASE_FILE" --armor --output "$SIMPLE_CA_GPG_KEY_FILE" \
  --export-secret-keys "$SIMPLE_CA_GPG_KEY_UID")

./build.py deb
./build.py apt --key "$SIMPLE_CA_GPG_KEY_FILE" --passphrase-file "$SIMPLE_CA_GPG_PASSPHRASE_FILE"
```

The same key signs every later build, so the clients that trust its `key.asc` keep trusting the
repository.

## Container image

```sh
SIMPLE_CA_REGISTRY=registry.example.com

./build.py docker build
./build.py docker push --registry "$SIMPLE_CA_REGISTRY"
```

- `./build.py docker build` builds `simple-ca:X.Y.Z` and `simple-ca:latest` for the version of the
  newest `CHANGELOG.md` entry, for `linux/amd64` and `linux/arm64`, into the local image store. It
  compiles the programs on the host, which needs Go, and packs them into the image.
- `./build.py docker push` pushes them to the registry of `--registry`, `SIMPLE_CA_REGISTRY` by
  default, without building (see [Docker](docker.md)).
- `--registry` of `docker build` names the image below a registry.
- `./build.py docker prune` removes the local tags of the older versions of the image, all but the
  image tagged `latest`, from the image store of the Docker engine (see [Docker](docker.md)).
- A platform, or a comma-separated list of them, given to `docker build` builds for them alone.
- `--apple` has all three use Apple `container` and its image store.

[Docker](docker.md) describes the image and how to run it.

## Internal releases

```sh
./build.py dist [--all] [--dpkg] [--rpm]
                               # write the archives of an internal release for the host, or with
                               # --all for every platform, to dist/, with --dpkg the Debian
                               # packages and with --rpm the RPM packages
./build.py dist --download current   # download every file of a GitHub release to dist/:
                               # latest, current or a version such as 1.41.0
```

`./build.py dist` writes the archives the release workflow builds for the platform of the host
to `dist/`, for an internal release of [release.py --no-tag](#releasing):
`simple-ca-X.Y.Z-<goos>-<goarch>.tar.gz` with the seven programs, `simple-ca-trust` included, and
`simple-ca-lite-X.Y.Z-<goos>-<goarch>.tar.gz` with `simple-ca-lite`, each a `.zip` on Windows,
built as the workflow builds them and versioned `vX.Y.Z` of the newest `CHANGELOG.md` entry,
`X.Y.Z` also for an entry `X.Y.Z-N`. It
refuses uncommitted changes, an entry that no commit has the summary of, and a host without
the toolchain of its own `simple-ca-trust`: Swift on macOS and the .NET SDK on Windows. The
programs of each archive are packed from `.build/pack-<archive>/`, removed afterwards.

```sh
./build.py install            # unpack the newest archives of dist/ for the host over bin/
./build.py install DIR        # the same, into DIR
```

`./build.py install` unpacks, for the host, the newest `simple-ca-X.Y.Z-<goos>-<goarch>` archive
and the newest `simple-ca-lite` one of `dist/` into `bin/`, or into `DIR` when given, which is
created when missing, overwriting the files there, and fails when `dist/` holds no archive for the
host.

```sh
./build.py msi [amd64|arm64]  # write the Windows installer of the archive of dist/, on Windows
```

`./build.py msi` writes `dist/simple-ca-X.Y.Z-windows-<arch>.msi` from `packaging/windows/simple-ca.wxs`
and the programs of `simple-ca-X.Y.Z-windows-<arch>.zip` of `dist/`, and removes the older
installers of the architecture from `dist/`. It runs on Windows alone, since Windows Installer
validates the installer, and needs the WiX tool 7.0.1, installed for all users with
`wix-cli-x64.msi` of its [release](https://github.com/wixtoolset/wix/releases/tag/v7.0.1), with its
EULA accepted, see [WiX and its EULA](#wix-and-its-eula); it adds the extensions `WixToolset.Util.wixext` and
`WixToolset.UI.wixext` itself, and writes `LICENSE` as the RTF file of the license page. The release
workflow builds both installers on a Windows runner and adds them to the release. See
[Windows service](windows-service.md#installer) for what the installer does.

```sh
./build.py pkg                # write the macOS installer of the archive of dist/, on macOS
```

`./build.py pkg` writes `dist/simple-ca-X.Y.Z-darwin-arm64.pkg` from the programs of
`simple-ca-X.Y.Z-darwin-arm64.tar.gz` of `dist/` and the files of `packaging/macos/`, with `pkgbuild`
and `productbuild` of macOS, and removes the older installers from `dist/`. The package is not
signed and needs no Apple developer account. The release workflow builds it on a macOS runner and
adds it to the release. See [launchd](launchd.md#installer-package) for what the installer does.

### WiX and its EULA

**Read this before building the Windows installer.** The official binary releases of WiX 7 are
offered under the [Open Source Maintenance Fee EULA](https://github.com/wixtoolset/wix/blob/main/OSMFEULA.txt):

- WiX 7 does not build until its EULA is accepted. Nothing in this repository accepts it for you:
  after reading it, accept it yourself with `wix eula accept wix7`, as the user who builds the
  installer, since the acceptance counts only for the user who runs the command. The release
  workflow of this repository accepts it for the builds of this project, so **a fork that runs the
  workflow accepts it too**.
- The EULA requires a maintenance fee from users who use WiX as part of revenue-generating
  activities and have an annual gross revenue of US$10,000 or more. Whether it applies to you or
  your organization is for you to determine. The license of simple-ca, MIT, does not cover or waive
  it.
- Only building the installer uses WiX. Building and testing the programs, the archives and the
  Debian and RPM packages does not, and neither does installing a released MSI.

The terms are those of the EULA and of the [WiX project](https://docs.firegiant.com/wix/osmf/); this
section is a summary.

`--all` writes the archives of every platform of the workflow, `linux` and `windows` for `amd64`
and `arm64`, and `darwin` for `arm64`, and `--dpkg` the Debian packages `X.Y.Z-1`, or `X.Y.Z-N`
for an entry `X.Y.Z-N`, and `--rpm` the RPM packages of the same versions, whether the entry is
tagged or not. How they are built depends on the host:

- **On macOS:** a full build. The Go programs are cross-compiled, and each `simple-ca-trust` is
  built by its own toolchain, so `--all` needs Swift and the .NET SDK, and is refused, before
  anything is built, without them. `--dpkg` and `--rpm` build the packages for amd64 and arm64
  with the [engine of the packages](#layout).
- **On another host:** a partial build. The archives are built as on macOS, but the `darwin`
  `simple-ca-trust`, which only macOS builds, is skipped with a note, and so is the `windows` one
  without the .NET SDK; those `simple-ca` archives are packed without it. `--dpkg` and `--rpm`
  build the packages as on macOS.

`--download RELEASE` builds nothing: it downloads every file attached to a GitHub release, listed
by the GitHub API, where the release workflow published the archives, the installers and the Debian
and RPM packages, so any host does it. `RELEASE` is `latest`, the newest release of GitHub;
`current`, the release of the newest `v` tag of the repository reachable from `HEAD`, where a tag
`vX.Y.Z-N` belongs to the release `vX.Y.Z`; or a version such as `1.41.0` or `v1.41.0`. It fails
when the release does not exist or has no file.

## Site

```sh
./build.py site                         # write the guides of a web server of its own to site/
./build.py site --binaries              # the same with the downloads and the apt repository
./build.py site --serve --binaries DEST # write the site of simple-ca serve --site to DEST
```

`./build.py site` writes the [site](serve.md#site) to `DEST`, `site/` by default, replacing it; it
refuses a `DEST` that holds anything but `index.html`, `assets`, `docs`, `downloads` and `apt`. It
always writes the guides. With `--binaries` it also needs the files of the release of the version of
the newest `CHANGELOG.md` entry in `dist/`, from
[`./build.py dist --all` or `dist --download`](#internal-releases), and the apt repository in
`apt/`, from [`./build.py apt`](#apt-repository); it copies every file of
that version, the archives, the installers and the Debian and RPM packages, to `DEST/downloads/`
with a sum file for each, `NAME.sha256` holding the line `sha256sum` writes for it, and the
repository to `DEST/apt/`. Then it writes the pages. Without `--serve`, every link of the pages is relative, the
landing page is `DEST/index.html`, and the scripts the pages load, Tailwind CSS and those of
`src/assets/webui/`, are copied to `DEST/assets/`; with `--serve`, the links start at `/`, there is
no landing page, and the pages link to the index page of `serve` as "All CAs".

`tools/site` writes the pages. It is a Go program of its own module, with its own `go.mod`, so the
module of `src/` does not depend on its Markdown library,
[goldmark](https://github.com/yuin/goldmark). It compiles each guide of `docs/` to a page of
`DEST/docs/`, as `docs/usage.md` to `docs/usage.html`, and writes the page of the first guide of
the menu again as `docs/index.html`; it writes `downloads/index.html` from the sum files of
`DEST/downloads/`, `apt/index.html` from `DEST/apt/Packages`, when they are there, and the
landing page, with the buttons of the downloads and the apt repository when the site has them. The pages take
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

`./build.py check` runs the tests of `tools/site` and writes the guides to a directory of `.build/`,
so a broken link of a guide fails the check. The tests also run in `tools/site`:

```sh
cd tools/site
GOWORK=off go test ./...
```

## Release workflow

A pushed tag `vX.Y.Z`, `vX.Y.Z-N` or `vX.Y.Z-PRE` builds its files with the workflow of
`.github/workflows/` on GitHub and adds them to its release: the release `vX.Y.Z` for a tag
`vX.Y.Z-N`, whose programs are those of `vX.Y.Z` and report that version, else the release of the
tag. The workflow:

- checks the formatting and runs `go vet`, in `src/` and in `migrations/`, but does not run the tests; they are run with
  `./build.py test` or `./build.py check`;
- builds `simple-ca-trust` with `build.py trust`: the Go version for `linux/amd64` and
  `linux/arm64`, the macOS version for `darwin/arm64` on GitHub's Xcode 27 image, and the
  Windows version for `windows/amd64` and `windows/arm64`, running on the installed .NET
  runtime;
- packs each into the archive of its platform, `simple-ca-X.Y.Z-<goos>-<goarch>.tar.gz`, a `.zip`
  for Windows, with `simple-ca`, `request-cert`, `token-setup`, `request-token`, `simple-ca-wif`
  and `simple-ca-trust`, and beside it the archive of `simple-ca-lite` alone,
  `simple-ca-lite-X.Y.Z-<goos>-<goarch>.tar.gz`, a `.zip` for Windows;
- builds the Debian packages with `./build.py deb linux/<arch>` for amd64 and arm64, each on a
  runner of its architecture, `simple-ca_X.Y.Z-N_<arch>.deb` and
  `simple-ca-lite_X.Y.Z-N_<arch>.deb`, `N` being 1 for a tag `vX.Y.Z`;
- builds the RPM packages with `./build.py rpm linux/<arch>` for x86_64 and aarch64 in the same way,
  `simple-ca-X.Y.Z-N.<dist>.<arch>.rpm` and `simple-ca-lite-X.Y.Z-N.<dist>.<arch>.rpm`;
- refuses a tag that is not on `main` or is not the version of the newest `CHANGELOG.md` entry;
- creates the release when it does not exist, with the archives and the packages and the message
  of its tag as notes, a prerelease for `-PRE`, and else adds each archive and package the release
  does not have, replacing none; a rerun, or a tag `vX.Y.Z-N` on a release that has the archives,
  only adds what is missing, such as the packages `X.Y.Z-N`.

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
   local release, unless an earlier `--push` made it; its message, which the workflow publishes as
   the release notes, is the entry followed by the entries released since the last annotated tag,
   local releases included, each under its own heading;
3. fast-forwards `main` to `dev`;
4. pushes `dev`, `main` and the tag in one atomic push to `origin`; the tag builds and publishes
   the release there.

`./release.py --no-tag` makes an internal release without a tag: it commits the entry as
`./release.py` does, and with `--push` it pushes `dev` alone, so `main` stays at the last tagged
release and nothing is built. The entry goes into the notes of the next annotated tag.

```sh
./release.py                  # release and tag the newest CHANGELOG.md entry, but push nothing
./release.py --push           # publish the newest CHANGELOG.md entry on origin
./release.py --no-tag --push  # push it to origin as an internal release, on dev alone
./release.py -n --push        # print the commands instead of running them
```

It runs on `dev` only. It refuses to commit changes for a released entry, and to publish an entry
whose tag is on `origin`; the next change needs a new entry. Only a tag is built: pushing `dev` or
`main` runs no workflow.

An entry `x.y.z-rc.1`, or with another pre-release, is released as `x.y.z` is, and the workflow
publishes it as a prerelease. An entry `x.y.z-N`, `N` from 2, is a later release of the same code
with changes to the documentation or the packaging alone, released and tagged `vx.y.z-N` as
`x.y.z` is; the workflow adds its Debian and RPM packages `x.y.z-N` to the release `vx.y.z`, which it
creates, with the archives, when `vx.y.z` has none.
