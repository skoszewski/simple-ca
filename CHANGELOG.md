# Changelog

## 1.44.0

feature: a new build system, make and the scripts of packaging/windows, builds simple-ca locally, on
Gitea and on GitHub.

- The workflow .github/workflows/build.yml builds the archives, the Debian and RPM packages and the
  installers for Windows and macOS of a pushed tag, and adds them to its release on GitHub.
- The workflow takes the images simple-ca-deb-builder and simple-ca-rpm-builder from the registry of
  the variable SIMPLE_CA_REGISTRY of the repository on GitHub.
- The releases on GitHub also have the Windows and macOS installers of simple-ca-lite.
- A tag of a pre-release, such as vX.Y.Z-rc.1, builds no release.

## 1.43.23

fix: make builds the packages on a Mac without further options, the signed apt and dnf repositories
and the site.

- On a Mac, make deb and make rpm build the packages for Linux when GOOS is not named, and take the
  builder images from the registry REGISTRY of the environment when DEB_IMAGE and RPM_IMAGE are not
  set. GOARCH=amd64 names the other architecture.
- make apt builds the signed apt repository apt/ from the Debian packages of the version in dist/,
  with the image simple-ca-deb-builder of REGISTRY and the key of SIMPLE_CA_GPG_KEY_FILE.
- make dnf builds the signed dnf repository dnf/ from the RPM packages of the version in dist/, with
  the image simple-ca-rpm-builder of REGISTRY and the same key. The packages of the repository are
  signed too.
- The image simple-ca-builder is dropped: simple-ca-deb-builder and simple-ca-rpm-builder hold the
  tools of the repositories.
- make site writes the site to site/, with the guides, the files of the version in dist/ and the apt
  and dnf repositories, for simple-ca serve --site, or with STANDALONE=1 for a web server of its
  own.
- make clean deletes everything the builds wrote, dist/ included.
- gitea-workflows/build.ps1 and windows.ps1 run without the rights of an administrator.
- packaging/windows/validate-msi.ps1 validates a Windows installer, which build-msi.ps1 and the
  workflows no longer do.
- The site has the page /dnf/ with the commands that add the dnf repository to a Fedora machine, and
  simple-ca serve --site serves it and links it.
- serve shows the downloads, the apt repository and the dnf repository of a site each when the site
  has it, where it showed the first two only together.
- dnf cannot be the name of an issuing CA, as it is a path of serve.

## 1.43.22

update: a Gitea server builds and publishes the Debian and RPM packages and the container image of a
release.

- The workflow .gitea/workflows/linux-packages.yml, started by hand for a tag or a branch, builds
  the Debian and RPM packages of simple-ca and simple-ca-lite for amd64 and arm64 on a Gitea server.
- The packages of a tag are published in the Debian and RPM registries of Gitea, which sign them, so
  that apt and dnf install them from there. It needs the variable PACKAGES_USER and the secret
  PACKAGES_TOKEN, a personal access token that may write packages.
- The packages of a branch are one download of the run, named after the commit.
- The workflow .gitea/workflows/container-image.yml, started by hand too, builds the container image
  for amd64 and arm64. The image of a tag is pushed to the registry of the variable
  SIMPLE_CA_REGISTRY; that of a branch stays in the image store of the Docker engine.

## 1.43.21

fix: the workflows of the local Gitea runner are in gitea-workflows.

- The workflows build-local.yml, linux.yml, macos.yml and windows.yml are in gitea-workflows/,
  beside the scripts that run them, in place of .gitea/workflows/. A Gitea server no longer lists
  them.

## 1.43.20

fix: request-cert requests a certificate only when it is needed, and uses the existing key.

- The new option --if-needed of request-cert keeps a valid certificate: a new one is requested only
  when a third of the validity or less is left, or when the certificate is missing, revoked, of
  another CA, or not for the key, the names or the days of the command.
- Without --force, an existing key is used for the request; it was an error. --force makes a new key
  and overwrites the existing one, and the token file of a setup code, as before.
- A service that renews on a timer adds --if-needed to its command; without it, every run requests a
  certificate.
- The Python, Node.js and shell scripts in examples/ are short examples of one request to the
  signing API. They take the token, the URL of the CA and the names; request-cert has the other
  options, the setup code and the token file.
- The three scripts take the URL of the CA from --ca-url or SIMPLE_CA_URL, no longer as their first
  argument, and the token from --token or SIMPLE_CA_TOKEN.
- The help page of serve names server as the certificate type request-cert requests without --type.
- release.py and changelog.py are single files, without the modules of lib/, and argparse writes
  their help. Their options and what they write, commit, tag and push are the same.

## 1.43.19

fix: an upgrade of the Debian package restarts the running server.

- An upgrade of the Debian package simple-ca restarts simple-ca.service and simple-ca-crl.timer when
  they run. It stopped them and did not start them again. Units that do not run stay stopped.

## 1.43.18

fix: one local Gitea workflow builds the files for the type of the machine.

- The workflow .gitea/workflows/build-local.yml builds the archives, installers, packages and the
  container image that the type of the machine allows. A Mac and a Windows machine together build
  all of them.
- gitea-workflows/build.sh on macOS and Linux, and gitea-workflows/build.ps1 on Windows, run it with
  the local Gitea runner and write the files to dist/.
- make dist fails when it cannot build simple-ca-trust, such as for Windows without the .NET SDK, in
  place of packing the archive without it.
- make rpm packs the RPM packages in the builder image that RPM_IMAGE names, so that it no longer
  needs a Fedora machine.
- make deb and make rpm also run on a Mac with a builder image, with Apple container.

## 1.43.17

fix: the build system is make and the scripts of packaging/windows alone.

- `build.py` and its modules are removed. `make` and the scripts of `packaging/windows/` build the
  programs, the archives, the packages, the installers and the container image.
- The GitHub workflow is removed, so a tag pushed to GitHub builds no release.
- The development guide has the commands of the tests, the builder images, the push of the container
  image, the signed apt repository and the site.
- The help and the error of `serve --site` name `tools/site --serve`, which writes the site.

## 1.43.16

fix: the local run of the Windows installer job works from PowerShell 7.

- gitea-workflows/windows.ps1 builds the installers also when it is started in PowerShell 7, where
  Expand-Archive failed.

## 1.43.15

fix: the Windows workflow runs with the local Gitea runner.

- gitea-workflows/windows.sh builds the Windows archives on a Linux machine with Docker, and writes
  them to dist/.
- gitea-workflows/windows.ps1 builds the installers of the archives in dist\ on a Windows computer,
  and writes them to dist\.

## 1.43.14

fix: the Windows programs have the file version of their release.

- The file version of simple-ca-trust.exe is the version of the release, in place of 1.0.0.0 in
  every release.
- The other Windows programs, which had no file version, have the version of the release, and their
  file properties name the program, the product and the company.
- The Windows installer of simple-ca no longer sets REINSTALLMODE, which made WiX report the warning
  ICE40. An upgrade replaces the programs because their file version is higher.

## 1.43.13

fix: the Windows installers are validated when they are built.

- packaging/windows/build-msi.ps1 validates the installer with wix msi validate, and fails when it
  finds errors.

## 1.43.12

fix: the documentation installs WiX for all users of the Windows machine.

- docs/development.md installs WiX 7.0.1 with wix-cli-x64.msi in place of dotnet tool, which
  installs it only for the user who runs it, and no longer asks for the .NET SDK to build the
  Windows installer.
- docs/development.md says that the EULA of WiX is accepted by the user who builds the installer.

## 1.43.11

update: a Gitea workflow builds the Windows archives and installers.

- .gitea/workflows/windows.yml, started by hand, builds the archives of simple-ca and simple-ca-lite
  for amd64 on Linux and their installers on Windows, and uploads both as downloads named after the
  commit.

## 1.43.10

fix: the Linux workflow packs the Debian packages on a Gitea runner without root rights.

- make deb with DEB_IMAGE gives the image the directory of the compiled programs in a job of a Gitea
  runner that is not run by root, where the image found an empty directory.

## 1.43.9

update: a Gitea workflow builds the Linux archives and Debian packages, and a script runs it with
the local Gitea runner.

- .gitea/workflows/linux.yml, started by hand, builds the archives and the Debian packages of
  simple-ca and simple-ca-lite for amd64 and arm64, and uploads them as one download named after the
  commit.
- gitea-workflows/linux.sh runs the workflow on a Linux machine with Docker, and writes the files to
  dist/.
- make deb packs the compiled programs with docker in the image DEB_IMAGE when it is set.

## 1.43.8

update: the setup of the Gitea runners is in a directory of its own, outside this repository.

- gitea-workflows/runnerctl.sh and gitea-workflows/gitea-runner.service are removed.
  gitea-workflows/ holds the script that runs the macOS workflow, macos.sh.

## 1.43.7

update: runnerctl.sh downloads the Gitea runner, and configure adds only the directory of go to the
PATH of its service.

- gitea-workflows/runnerctl.sh download installs the latest release of the runner from gitea.com as
  /usr/local/bin/gitea-runner on Linux and macOS, after checking its checksum.
- gitea-workflows/runnerctl.sh configure sets the PATH of the systemd or Homebrew service, with the
  directory of go added when it is not there, in place of the PATH of the shell.
- gitea-workflows/runnerctl.sh configure names the file it wrote, which can be viewed and edited.
- gitea-workflows/runnerctl.sh download and unregister need jq.

## 1.43.6

update: a script installs, registers, configures, starts and stops the Gitea runner on Linux and
macOS.

- gitea-workflows/runnerctl.sh install sets up the systemd service gitea-runner on Linux, with the
  unit gitea-workflows/gitea-runner.service, a user of its own and /etc/gitea-runner/config.yaml,
  for the program /usr/local/bin/gitea-runner. On macOS it installs gitea-runner with Homebrew.
- gitea-workflows/runnerctl.sh register and unregister add the runner to the repository on Gitea and
  remove it, with gt. The labels are those given to register, else macos on macOS and the default
  labels of gitea-runner on Linux.
- gitea-workflows/runnerctl.sh configure sets the PATH of the shell and the given variables for the
  runner and its jobs, and env-file prints the location of the file that holds them:
  /etc/gitea-runner/gitea-runner.env on Linux, $HOME/.homebrew/services/gitea-runner.env on macOS.
- gitea-workflows/runnerctl.sh start and stop control the runner, the service gitea-runner of
  systemd on Linux and of Homebrew on macOS.

## 1.43.5

fix: the steps of the macOS workflow are named after what they do.

- The steps of .gitea/workflows/macos.yml are Check out the repository, Build the archives and
  installers, Shorten the commit hash, and Upload the archives and installers.

## 1.43.4

update: a Gitea workflow builds the macOS archives and installers, and a script runs it with the
local Gitea runner.

- .gitea/workflows/macos.yml, started by hand, builds the macOS archives and installers of simple-ca
  and simple-ca-lite and uploads them as simple-ca-macos-COMMIT.
- gitea-workflows/macos.sh runs the workflow on a Mac with gitea-runner, without a Gitea server, and
  writes the files to dist/.

## 1.43.3

update: simple-ca-lite has installers for Windows and macOS.

- packaging/windows/build-msi.ps1 builds simple-ca-lite-X.Y.Z-windows-ARCH.msi from the archive of
  simple-ca-lite. It installs simple-ca-lite.exe and adds its folder to the PATH.
- make pkg builds simple-ca-lite-X.Y.Z-darwin-arm64.pkg beside the installer of simple-ca. It
  installs simple-ca-lite and simple-ca-lite-uninstall to /usr/local/bin.
- Both can be installed beside simple-ca. The guide of simple-ca-lite describes them.
- build.py msi and build.py pkg keep the installers of simple-ca-lite in dist/.

## 1.43.2

update: a PowerShell script creates the Windows archives from the programs of bin.

- packaging/windows/create-archive.ps1 packs the programs of bin\, built by build-binaries.ps1, into
  the Windows archives of dist\, from which build-msi.ps1 builds the installer.

## 1.43.1

update: PowerShell scripts build the programs and the installer on Windows and set up SSH access.

- packaging/windows/build-msi.ps1 builds the Windows installer from the archive of make GOOS=windows
  dist. It needs only WiX 7.0.1, and replaces make msi.
- packaging/windows/build-binaries.ps1 builds every program on Windows to bin\, for the computer or
  for the architecture -Arch. It needs Go, the .NET SDK 10 or newer, and Git.
- The Makefile is for macOS and Linux, which build the programs and archives for Windows.
- tools/windows/enable-ssh.ps1 installs and starts OpenSSH Server, opens port 22 for the Domain,
  Private and Public firewall profiles, and adds public keys for the administrators.
- The keys are given with -PublicKey or downloaded from GitHub with -GitHubUser.

## 1.43.0

update: a Makefile builds the programs, archives, packages, installers and the container image.

- make builds every program for the system to bin/, with simple-ca-trust, and make migrations the
  migration programs to migrations/bin/. GOOS and GOARCH name another platform.
- make dist writes the release archives to dist/, and make pkg and make msi build the macOS and the
  Windows installer from them.
- The Windows simple-ca-trust is built on every system with the .NET SDK 10 or newer, and the macOS
  one on macOS.
- make deb and make rpm build the Debian packages on Ubuntu and the RPM packages on Fedora with
  dpkg-buildpackage and rpmbuild, without a container.
- make image builds the container image for linux/amd64 and linux/arm64, with Apple container on a
  Mac and Docker elsewhere. ENGINE and IMAGE_PLATFORMS name another engine and other platforms.
- build.py works as before.

## 1.42.15

update: build.py compiles the programs of the container image with the Go of the host, and build.py
quick builds the Linux programs and the image for amd64 and arm64.

- build.py docker build and publish compile the programs of the image simple-ca with the Go of the
  host, to .build/linux-amd64/ and .build/linux-arm64/, and src/Dockerfile only packs them, so that
  nothing is compiled in a container. Both need Go on the host.
- build.py quick compiles all seven programs for linux/amd64 and linux/arm64 to the same directories
  and packs the image for both, with Docker or with --apple with Apple container. It takes --context
  and --registry of docker build.
- The Docker mode of tests/oidc-vault packs its image with the programs of .build/, which build.py
  quick builds.
- The release workflow sets up Go without its cache, so its jobs no longer warn that the cache
  cannot be restored.

## 1.42.14

fix: build.py docker build and publish build the image for amd64 and arm64.

- build.py docker build and publish build the image for linux/amd64 and linux/arm64 when no platform
  is given, with Docker and with Apple container, where they built it for the architecture of the
  engine alone. A platform given on the command line builds for it alone, as before.
- The variable SIMPLE_CA_BUILD_NATIVE_ONLY limits the image to the architecture of the engine too,
  and refuses another platform.

## 1.42.13

fix: the container images name their version in a label, and build.py builds them with docker buildx
build without --load.

- The images that build.py builds have the label org.opencontainers.image.version with the version
  of the newest entry of CHANGELOG.md, and org.opencontainers.image.title with the name of the
  image, so that the version of simple-ca:latest can be read from the image and, without pulling it,
  from the registry.
- The builder images have both labels too, in place of those of their base images.
- build.py runs docker buildx build without --load. The images reach the image store of Docker with
  a builder of the docker driver, the default one.

## 1.42.12

fix: the Development and Docker guides describe the option --apple of build.py.

- The Development guide lists the actions that take --apple, says which of them need the running
  builder of Apple container, and describes how apt builds the repository with it.
- The Docker guide describes docker build, docker push and docker prune with --apple.

## 1.42.11

fix: build.py runs every action that uses Docker with Apple container when given --apple.

- build.py docker build, docker push, docker prune, apt, setup, test, check and publish take --apple
  and then use Apple container in place of Docker. With it, test and check run the tests in the
  image of src/Dockerfile.test, as --docker does with Docker.
- build.py deb, rpm and dist take --apple too, and with it never fall back to Docker. Without it
  they still use Apple container on a Mac that has it, else Docker.
- The options --apple and --context are refused together.

## 1.42.10

fix: build.py migrations takes the platform to build the migration programs for.

- build.py migrations all|VERSION GOOS/GOARCH builds the programs for the platform, as
  migrations/bin/simple-ca-migration-VERSION-<goos>-<goarch>, with .exe on Windows. Without a
  platform it builds for the host, as before.

## 1.42.9

fix: deb, rpm and dist build the packages of amd64 and arm64 with the local container engine, in
builder images built when missing, publish --push without a registry is refused, and a type checker
reports no errors in build.py and its modules outside lib/changelog and lib/release.

- build.py deb, rpm and dist --dpkg and --rpm build for amd64 and arm64, deb and rpm for one of them
  given as linux/ARCH. They use Apple container on a Mac that has it, else Docker; --context selects
  Docker, and the option --apple is gone.
- The packages are built in the images simple-ca-deb-builder:26.04 and simple-ca-rpm-builder:45,
  each one image of linux/amd64 and linux/arm64. apt, deb, rpm, dist and publish build a builder
  image that is missing, and setup builds all of them anew.
- The variable SIMPLE_CA_BUILD_NATIVE_ONLY limits the packages and their builder images to the architecture of the
  engine.
- deb, rpm, dist and setup take an optional cache of the builder images of the packages
  from --registry or REGISTRY: a missing image is pulled from it, and setup --push fills it. Without
  it nothing of them is pulled or pushed. SIMPLE_CA_REGISTRY is the registry of the image simple-ca
  alone.
- The programs of the packages are compiled on the host with both engines, which needs Go.
- fail() of build.py is declared as never returning, and the version of the newest entry and the
  module line of src/go.mod are checked where they are read.
- build.py dist --download fails with a message on a src/go.mod without a module line.
- build.py publish --push without --registry or SIMPLE_CA_REGISTRY is refused, where it pushed
  nothing and succeeded.

## 1.42.8

update: the releases hold simple-ca and simple-ca-lite as RPM packages for x86_64 and aarch64,
tested on Fedora, and build.py builds both kinds of packages with Apple container too.

- build.py rpm builds the RPM packages with rpmbuild on Fedora, with Docker, or with Apple container
  for aarch64 with --apple.
- The packages hold the files and units of the Debian packages. The simple-ca package creates the
  user simple-ca and /etc/simple-ca, restarts a running server on upgrade and stops its units on
  removal.
- build.py dist --rpm and publish --binaries build the RPM packages, and the release workflow adds
  them to the release.
- build.py deb takes --apple, which builds the arm64 Debian packages with Apple container.
  With --apple, deb and rpm compile the programs on the Mac and the container only packs them.
- build.py dist, deb, rpm and publish compile with the module versions of go.mod alone, without
  go.work.
- build.py check and the release workflow check the formatting of migrations/ and vet it, and
  build.py clean bin also empties migrations/bin/.

## 1.42.7

update: the code the migration programs share is the package migrations/lib, and
simple-ca-migration-1.42.0 is smaller.

- The command line, the strict reading and the writing of JSON files and the CA directories of a
  tree are in migrations/lib, in the Go module of migrations/, which needs the Go standard library
  alone.
- simple-ca-migration-1.42.0 does the same conversion with the standard library JSON, which writes
  the members of certificate records in alphabetical order, and build.py builds it stripped of its
  symbols.
- simple-ca-migration-1.42.0 prints one line for each CA it migrated, without counts.

## 1.42.6

fix: serve starts with an oidc-users.json it cannot use and logs the failures that stop it with
their time, and the migrations are Go programs that build.py builds, in place of Python scripts.

- serve and a console session start with an oidc-users.json that does not read or validate: serve
  logs it as oidc.users and gives no OIDC user a profile, and verify still reports it as an error.
- A failure that stops serve or keeps it from starting is a serve.error record of its log, with its
  time, in place of an ERROR line without one.
- build.py migrations all or VERSION builds migrations/VERSION/main.go to
  migrations/bin/simple-ca-migration-VERSION.
- simple-ca-migration-1.42.0, with the option --ca-dir, takes the place of
  migrations/1.42.0/apply_migration.py.
- The refusal of an acme.json of 1.41 names simple-ca-migration-1.42.0.

## 1.42.5

fix: serve, token create, the certificate names and the service installs refuse or leave out what an
attack surface analysis found them to accept, the OIDC sign-in, the throttle and the logs no longer
let a client abuse them, a request no longer fails while a file it reads is replaced, and the
Windows installer protects the CA data folder.

- GET /oidc-callback and GET /self-cert of serve answer 404 while the OIDC sign-in is off.
- The signing form of serve checks the token or setup code before it takes the locks of the signing.
- serve locks secrets-db.json only for a one-time code that matches one of its secrets.
- The tokens page renews a token of the scope self-cert for its own OIDC user alone; token renew on
  the CA host renews any.
- A --host or --network of token create on the command line leaves out the context values of both.
- service macos install and service windows install refuse --ca-dir after --.
- A certificate name that gives ca_cert.pem in any letter case, such as CA, is refused.
- The days of a context no longer set the validity of a CRL, which days.crl or --days does.
- The OIDC callback page shows the error of the provider only for a sign-in that the browser tab
  started.
- Only a token given by the OIDC sign-in forgets the refused attempts of a client, and a missing
  nonce or a used ID token is counted and audited.
- ACME refuses an unsupported algorithm, or a key of another kty, before it builds the key.
- The route and reason of auth.refused and the path of http.request are cut to 256 bytes.
- serve refuses with 403 a browser request of another origin that is not GET, HEAD or OPTIONS.
- With simple-storage 0.2.2, reading a file that is replaced at the same time, such as
  tokens-db.json during setup code exchanges, no longer fails with "symbolic link".
- The Windows installer gives the CA data folder, on a first and on a clean installation, to SYSTEM,
  Administrators and LocalService alone, resets the rights of what it holds, and warns on a first
  installation when it is not empty.
- build.py runs on a computer without git, where it failed at its start.

## 1.42.4

update: the OIDC sign-in of serve is tested against HashiCorp Vault as the OIDC provider by the
suite tests/oidc-vault.

- tests/oidc-vault/run.py tests the OIDC sign-in, user mapping, refusals, user certificates,
  sso_providers, the ID token algorithms and CORS against the identity OIDC provider of Vault
  Community Edition, with Vault and serve on this machine (local), in an LXD container (lxd) or in
  three Docker containers (docker).
- tests/oidc-vault/README.md describes the requirements, the modes, the fixtures and the checks of
  the suite.

## 1.42.3

fix: build.py clean empties the directories of its scopes and keeps them.

- build.py clean removes the files and subdirectories in bin/, .build/, dist/, apt/, site/ and the
  build directories of simple-ca-trust, and no longer removes those directories themselves.

## 1.42.2

fix: build.py clean removes only the build files of the scopes it is given, all for every one.

- build.py clean needs at least one scope: bin, build for .build/, dist, apt, site, trust for the
  build files of simple-ca-trust, or all for every one, which takes no other scope.

## 1.42.1

fix: serve and console do not start on a CA tree whose stores this version cannot read, such as a
tree of 1.41 that is not migrated, and simple-ca verify checks the compatibility and the consistency
of every store of a CA tree.

- serve and a console session on a CA tree run the compatibility checks of every store of the root
  CA and its issuing CAs at start, and do not start when one fails: the settings, theme.json,
  oidc-users.json, federation-config.json, the certificates, the CRLs, the tokens, the secrets and
  the ACME state.
- simple-ca verify runs the compatibility and the consistency checks of every store of a CA tree,
  with serve and the CRL timer stopped, prints a line of the category OK for each CA and store, or a
  line for each problem, of the category WARNING for a problem that leaves the CA working, such as a
  certificate without its copy in newcerts, and ERROR for any other, and exits 1 when there is an
  error.
- The categories of verify are coloured on a terminal, decided as Python 3.13 and later do:
  SIMPLE_CA_COLORS=0 or 1, then NO_COLOR, FORCE_COLOR and TERM=dumb; --no-color turns the colour
  off.
- tokens-db.json and secrets-db.json refuse a member they do not know instead of dropping it; a
  tokens-db.json without version is still refused for its version.
- An oidc-users.json that does not read stops serve at start; it was read as missing.
- MIGRATIONS.md ends the upgrade to 1.42 with simple-ca verify.

## 1.42.0

feature: an ACME account is an internal token of tokens-db.json, a certificate record names the JWT
ID of the token it was issued with, the tokens lose their lists of serials, tokens-db.json has a
version, simple-ca-convert is removed, and migrations/1.42.0/apply_migration.py migrates a tree of
1.41.

- A certificate issued through the signing API, the signing form, the certificate page, the OIDC
  sign-in or ACME is recorded in certificates-db.json with token, the JWT ID of the token or ACME
  account it was issued with.
- The tokens no longer keep the serials of their certificates: token list loses the CERTS column,
  token describe the Certificates line, and the token page, /tokens/api/tokens and
  /api/token-describe the certs member.
- An ACME account is a token of tokens-db.json named acme: and the account ID, with no scopes and no
  expiry, which holds the account key, its thumbprint, the contacts and the status; acme.json holds
  the orders and the authorizations alone, and an account revokes the certificates whose record
  names its token, a deactivated account too.
- A token named TYPE:ID is internal: token list, describe, renew, revoke and purge, the token page
  and the signing API neither show nor change it, and no JWT is signed for it.
- tokens-db.json has version 1; a tokens-db.json without version, and an acme.json with accounts or
  certs, are refused with a pointer to MIGRATIONS.md.
- simple-ca-convert is removed from the release archives, the Debian package and the Windows
  installer; every installation is of 1.34 or later, which it converted to.
- migrations/1.42.0/apply_migration.py, a Python 3 script of the repository and the source of the
  release, migrates a CA tree of 1.41 offline: the ACME accounts become tokens of the same account
  IDs, a pending token gets its JWT ID, and the records of the certificates of a token or account
  get its JWT ID, also a self-cert certificate stored in another CA of the tree.
- Every token gets its JWT ID when it is made, a token waiting for its setup code too, and the
  exchange of the code keeps it; a certificate signed with a setup code names its token.
- A token has the scopes it was given and no other: an entry of tokens-db.json without scopes no
  longer has the scope sign; token create keeps sign as its default.
- A token without expires has expired.

## 1.41.6

fix: serve checks the credential of a request before it reads the body, does no work for tokens,
setup codes and secrets that cannot exist, serves the scripts of a page only with the page, and the
ACME server verifies a request before it takes the issuance lock and bounds its state; the packages
serve only this machine and without the web UI pages.

- POST /api/sign, /api/crl, /api/federation-token, their /CA variants and /api/self-cert check the
  content type, then the token, and read the body for an accepted token alone: a refused token is
  answered with 401 and counted, and a client held back with 429, whatever the body is; a bad body
  of an accepted token is answered with 400 or 413 as before.
- The routes of setup codes, one-time secrets, token describe and the bearer tokens of the pages
  skip a CA without tokens-db.json or secrets-db.json, which cannot hold a token, a setup code or a
  secret, and make no lock file for a missing secrets-db.json.
- The scripts audit.js, certs.js, login.js, secrets.js, tokens.js and webui.js of /assets/webui/ are
  404 Not Found without --webui, and outline.js without --site DIR.
- ACME: a request signed with an account is verified against the account read from acme.json without
  its lock and without the issuance lock, so a request that is refused no longer makes the signing
  API, the CRL API and ACME wait.
- ACME: acme.max_orders counts the orders of an account of the last 7 days, whatever their status,
  so acme.json is bounded by the limits; a deactivated authorization no longer frees a slot.
- ACME: finalize answers 404, 401 or 403 for an order that is unknown, of another account or not
  ready before it parses the CSR; revoke-cert signed with a bare key that is not the key of the
  certificate answers 403 before it takes the issuance lock.
- ACME: the outcome of a validation is written only to a challenge that is still being processed and
  an authorization that is still pending, so a deactivated or invalid authorization stays final; a
  validation whose result could not be written is written again once.
- The systemd unit, the Windows installer and the launchd agent start serve with --address
  127.0.0.1 --port 8080 and without --webui, and the compose file and the Kubernetes manifest start
  it without --webui; other hosts and the pages need --address and --webui, as the documentation of
  each package describes.
- MIGRATIONS.md lists the drop-in that a host serving other hosts or the pages through the unit of
  the Debian package makes, since the package replaces the unit on an upgrade.

## 1.41.5

fix: the releases have an unsigned macOS installer of the programs.

- The releases have simple-ca-X.Y.Z-darwin-arm64.pkg, an unsigned installer for Apple silicon and
  macOS 15 or later, which installs the programs to /usr/local/bin and creates no launch agents.
- An upgrade with the installer replaces the programs and restarts serve where its launch agent is
  loaded.
- The installer adds simple-ca-uninstall, which removes the programs and keeps the launch agents and
  the CA directory.
- ./build.py pkg writes the installer from the macOS archive of dist/, on macOS.

## 1.41.4

fix: the documentation, the Claude skill and the help of serve --tls-key-password-file match the
behavior of the programs.

- The msiexec example with SERVEARGS in the Windows service documentation sets the TLS certificate
  and key of serve, and the steps after the installer create the CA and start the service that the
  installer registered.
- The documentation and the help of serve state that SIMPLE_CA_TLS_KEY_PASSWORD comes before a
  password file of the TLS key and is not given with one.
- The documentation lists secrets among the reserved issuing CA names, request-cert among the via
  values of the audit log and every command group of simple-ca, and describes the takeover of a
  PID-only lock file, the journal PRIORITY values and the /help/ page of a go install build.
- The examples create the CA directory before ca create, run go in src/, state which token-setup
  accepts a URL with a path, and use X.Y.Z in the package and archive names.
- The development guide lists all programs of the builds and of the release archives, and the output
  of a refused build.py command line.
- The simple-ca skill names what makes a CA directory, when token-setup stores the token in a file
  and the --yes option of simple-ca-convert.

## 1.41.3

fix: an upgrade with the Windows installer replaces only the programs and keeps the configuration of
the service and of its CRL task, and the installer is built with WiX 7.0.1.

- An upgrade with the Windows installer stops the service, replaces the programs and starts the
  service; the service, the simple-ca-crl task, the event source and the PATH entry are not changed.
- The installer has an Upgrade page with a Clean install checkbox, CLEANINSTALL=1 in a silent
  installation, which replaces the service and the task with the default ones.
- Uninstalling the installer keeps the CA data folder also when it is empty.
- Versions 1.41.0 to 1.41.2 delete the service and the task when they are removed: uninstall them,
  install this version and configure the service.
- The Windows installer is built with WiX 7.0.1, whose EULA each builder has to accept; see "WiX and
  its EULA" in the development guide.

## 1.41.2

fix: on Windows a command or serve waits for a lock of the CA directory that another writer is
releasing, instead of failing with "Access is denied".

- simple-ca is built with simple-storage 0.2.1, which has the Windows fix of the lock files.

## 1.41.1

fix: build.py dist --download takes latest, current or a version and downloads every file attached
to that GitHub release to dist/, the Windows installers included, and site --binaries puts every
file of the release in dist/ on the downloads page.

- dist --download RELEASE, and publish --binaries --download RELEASE, list the files of the release
  through the GitHub API and download all of them, so the Windows installers
  simple-ca-X.Y.Z-windows-amd64.msi and arm64 are in dist/; RELEASE is latest, the newest release of
  GitHub, current, the release of the newest tag of the repository, or a version.
- site --binaries, and publish --binaries, copy every file of the release in dist/, the archives,
  the Windows installers and the Debian packages, to downloads/ with their sum files, so the
  downloads page lists them.

## 1.41.0

feature: simple-ca has the command service, which installs serve and the daily CRLs as the launch
agents of macOS, replacing the Python programs of the macOS archive, and as a Windows service with a
scheduled task, and the release has a Windows installer with a license page and the choice of the
program and CA folders.

- simple-ca service macos install, uninstall, load and unload manage the launch agents of serve and
  of the daily CRLs; they have the options of the earlier simple-ca-macos-install and
  simple-ca-macos-service, install has --ca-dir too, and uninstall unloads the agents and removes
  their files. The programs simple-ca-macos-install and simple-ca-macos-service are no longer in the
  macOS archive.
- simple-ca service windows install registers serve as the Windows service simple-ca, started
  automatically, run as LocalService or --account, restarted 5 seconds after it fails, logging to
  the Windows Event Log or with --log file to serve.log, and the scheduled task simple-ca-crl of the
  daily CRLs; uninstall removes them. See docs/windows-service.md.
- serve runs as a Windows service when the service control manager starts it, and stops when the
  service stops or the system shuts down.
- serve takes --log-file, which appends its records to a file, and serve and crl create
  take --key-password-file, the counterpart of SIMPLE_CA_KEY_PASSWORD_FILE.
- The groups of the commands of simple-ca may be nested, as in service macos install.
- The release has the Windows installers simple-ca-X.Y.Z-windows-amd64.msi and arm64, which show the
  MIT license and let the user choose the folder of the programs and the CA directory, and install
  the programs, the PATH entry, the service and the CRL task; build.py msi writes them on Windows
  with WiX 5.0.2, and the release workflow builds them on a Windows runner.
- token describe takes an argument with a Windows path separator as a file.

## 1.40.2

fix: the help, messages, prompts and documentation call the password of the private keys a password,
as the variables and options do, passphrase stays for the GPG key of build.py, and build.py test and
check run without the SIMPLE_CA_ variables of the shell and with --docker run the tests in Docker.

- The prompt for the CA key password reads Password for private keys: and the TLS key one Password
  for the TLS key:, and the messages say no password for private keys, no password for the TLS key
  and wrong password.
- The help of the commands that read an encrypted CA key, of ca create --encrypt-key and
  of --tls-key-password-file says password.
- build.py test and build.py check run the Go commands without any variable that starts with
  SIMPLE_CA_.
- build.py test --docker and build.py check --docker run the tests in the image of
  src/Dockerfile.test, in the Docker context that docker selects or --context names.

## 1.40.1

fix: the token, certificate, audit and secret pages send the browser to the index page when they
have no token, for example after Sign out, instead of showing the login dialog without the SSO
option.

- The pages `/tokens/`, `/certificates/`, `/audit/` and `/secrets/` go to the index page, which has
  Login and Login with SSO, when the tab has no token, and after Sign out; a refused token or a
  token without the scope of the page still shows the dialog with the reason.

## 1.40.0

feature: the SSO login: simple-ca.json takes the list sso_providers next to oidc, the index page has
a Login with SSO button next to Login that opens a dialog of the providers, and request-cert
has --oidc-provider.

- The new setting `sso_providers` of `simple-ca.json` is a list of the settings of `oidc`, each with
  an `id`; `oidc` and `sso_providers` exclude each other, and `oidc` alone is the provider `oidc`.
- The Login with SSO button of the index page, next to Login, opens a dialog with a button for each
  provider, its label and its vendor under it, and a Cancel button; the login dialog has no OIDC
  button, and the pages `/sign` and `/token-setup` open the same dialog.
- `GET /api/sso` answers the list of the providers; `GET /api/oidc` answers the default one, and
  `POST /api/oidc-token` takes an optional `provider`.
- The token, the `token.oidc` and the `cert.issue` entries of the audit log name the `provider`.
- `request-cert --oidc` and `--oidc-device` take `--oidc-provider ID`, needed when several providers
  have a `cli_client_id`.
- The examples hold `examples/oidc/sso-providers/`.

## 1.39.2

fix: build.py docker prune removes the older versions of the image from the image store of the
Docker engine, or with --dry-run only lists them, --prune of docker build and publish is removed,
and --registry is repeatable and SIMPLE_CA_REGISTRY takes several registries.

- `./build.py docker prune [--image NAME] [--registry REGISTRY] [--dry-run]` removes every tag of
  the image whose image is not the one tagged `latest`, with the docker CLI; --dry-run only lists
  them.
- The option `--prune` of `docker build` and `publish` is removed.
- `--registry` is repeatable and SIMPLE_CA_REGISTRY takes white-space separated registries: `docker
  build` tags the image as `:X.Y.Z` and `:latest` below each of them, `docker push` pushes to each,
  and `docker prune` prunes below each.

## 1.39.1

fix: simple-ca-macos-install has only options of its own, and the arguments after -- are those of
simple-ca serve in its launch agent.

- The options `--ca-dir`, `--tls-cert`, `--tls-key` and `--tls-key-password-file` of
  `simple-ca-macos-install` are removed; the arguments after `--` are the arguments of `simple-ca
  serve`, instead of `--address 0.0.0.0 --port 8080 --webui` when given.
- The CA directory of both agents is `SIMPLE_CA_DIR` of the installer, `$HOME/Library/Application
  Support/simple-ca` when it is not set, written as `SIMPLE_CA_DIR` of the agents.

## 1.39.0

feature: the macOS archive holds the programs simple-ca-macos-install and simple-ca-macos-service,
which install, load and unload the launch agents of simple-ca serve and of the daily CRLs, and
examples/launchd is removed.

- `simple-ca-macos-install` writes the launch agents, with their plists as templates inside the
  program, and `simple-ca-macos-service` loads and unloads them; both are unpacked beside
  `simple-ca`, and the installer runs the `simple-ca` beside itself unless `--executable` names
  another.
- `install.py` and `simple-ca-service.py` of `examples/launchd/` are replaced by these programs, and
  the plists of that directory by the templates; the options of the installer and of the service do
  not change.
- `./build.py build` for darwin copies the programs to `bin/`, and `./build.py dist` and the release
  workflow pack them into the macOS archive.

## 1.38.1-2

fix: examples/launchd/install.py sets the HTTPS certificate, key and key passphrase file of the
serve agent with --tls-cert, --tls-key and --tls-key-password-file, and the launchd guide creates
the CA directory and the CA in its installation.

- `install.py --tls-cert FILE --tls-key FILE [--tls-key-password-file FILE]` sets
  `SIMPLE_CA_TLS_CERT`, `SIMPLE_CA_TLS_KEY` and `SIMPLE_CA_TLS_KEY_PASSWORD_FILE` in the `serve`
  plist as full paths; the CRL plist is left as it is. The certificate and the key are given
  together, and every file must exist.
- The installation of the launchd guide creates the CA directory and the CA with `SIMPLE_CA_DIR`,
  `mkdir -p` and `simple-ca ca create`; `ca create` stops when the directory does not exist, and
  without `SIMPLE_CA_DIR` it creates the CA in the working directory.

## 1.38.1

fix: an encrypted --tls-key of serve is decrypted with a passphrase of its
own, --tls-key-password-file, SIMPLE_CA_TLS_KEY_PASSWORD_FILE or SIMPLE_CA_TLS_KEY_PASSWORD, never
with the passphrase of the CA keys.

- serve reads the passphrase of an encrypted TLS key from `--tls-key-password-file`, else
  `SIMPLE_CA_TLS_KEY_PASSWORD_FILE`, else `SIMPLE_CA_TLS_KEY_PASSWORD` (not both of the last two),
  else the prompt of a terminal, before it listens; without one it does not start.
- The passphrase of the CA keys, `SIMPLE_CA_KEY_PASSWORD` and `SIMPLE_CA_KEY_PASSWORD_FILE`, is no
  longer used for the TLS key, whose certificate may be an external one; a TLS key made by `cert
  create` under the CA passphrase needs the same passphrase given as the TLS one.

## 1.38.0

feature: simple-ca ca create --encrypt-key makes the passphrase of the private keys with the root
CA, simple-ca password makes a random password, and the secret page generates and copies the value
of a secret.

- `ca create --encrypt-key` of a root CA, without `SIMPLE_CA_KEY_PASSWORD` or an existing file of
  `SIMPLE_CA_KEY_PASSWORD_FILE`, makes a passphrase of 24 random bytes in base64, writes it to the
  missing file of `SIMPLE_CA_KEY_PASSWORD_FILE` as a new file of mode 0600, else prints it on
  stderr, and encrypts the root CA key with it; with a passphrase given, the key is encrypted with
  that one. It is refused with `--issuing-ca`, `--recreate` and `--csr`.
- `password [--length N] [--output FILE]` prints a password of N random bytes in base64, 24 by
  default and a multiple of 3, or writes it to FILE, a new file of mode 0600; the file is written
  through the local file system whatever the storage of the CA.
- Both are in `simple-ca-lite` too.
- The dialog creating a secret on the secret page has Generate password, which puts a password of 24
  random bytes in base64 in the value, and Copy secret, which copies the value to the clipboard.
- The guides systemd and launchd make the passphrase file with `simple-ca password --output`.
- The options of `examples/launchd/install.py` and `simple-ca-service.py` expand environment
  variables, so their defaults are `$HOME/Library/...`, and the docs write `$HOME` for the home
  directory.

## 1.37.2-3

fix: the launch agents of examples/launchd have the labels pl.waw.koszewscy.simple-ca and
pl.waw.koszewscy.simple-ca-crl, the guide launchd installs simple-ca and creates the CA before
install.py and loads the agents apart from the installation, and install.py names simple-ca ca
create when the CA directory has no CA.

- The launch agents and their plists of `examples/launchd/` are named `pl.waw.koszewscy.simple-ca`
  and `pl.waw.koszewscy.simple-ca-crl`, from `io.github.skoszewski.simple-ca` and
  `io.github.skoszewski.simple-ca-crl`; agents installed with the old labels are unloaded with
  `launchctl bootout` and their plists removed from `~/Library/LaunchAgents`.
- The installation of the guide launchd puts `simple-ca` on the `PATH`, creates the CA with
  `simple-ca ca create`, then runs `install.py`; `simple-ca-service.py load` loads the agents under
  Managing the agents.
- `examples/launchd/install.py` refuses a CA directory without `ca_cert.pem` with `no CA; create it
  with simple-ca ca create first`.

## 1.37.2-2

update: examples/launchd has the launch agents of simple-ca serve and of the daily CRLs for macOS 27
or later with install.py, which installs them, and simple-ca-service.py, which loads and unloads
them.

- `examples/launchd/io.github.skoszewski.simple-ca.plist` runs `serve --webui` on port 8080 as the
  user who loads it, restarted after a failure, with 70 seconds to stop and its log in
  `~/Library/Logs/simple-ca/serve.log`.
- `examples/launchd/io.github.skoszewski.simple-ca-crl.plist` runs `crl create --all` daily at
  03:15, on the next wake when the Mac sleeps then, and at every login, with its output in
  `~/Library/Logs/simple-ca/crl.log`.
- `examples/launchd/install.py` writes both to `~/Library/LaunchAgents` with the full path of the
  `simple-ca` found on the `PATH` or given with `--executable`, of the CA directory
  `~/Library/Application Support/simple-ca` or `--ca-dir` and of the logs, and sets
  `SIMPLE_CA_KEY_PASSWORD_FILE` with `--key-password-file`.
- `examples/launchd/simple-ca-service.py load|unload [serve] [crl]` loads the agents with `launchctl
  bootstrap`, loading again one loaded already, or unloads them with `launchctl bootout`.
- The guide launchd describes the agents, both scripts and the passphrase of encrypted keys.

## 1.37.2

fix: the site holds the guides always and the downloads and the apt repository with ./build.py
site --binaries, and simple-ca serve --site follows what the site holds.

- `./build.py site` writes the guides alone, needing neither `dist/` nor `apt/`, and `--binaries`
  adds the release archives and the apt repository; the landing page of a site of its own shows the
  Downloads and Apt Repository buttons only with them.
- `./build.py publish` runs `site` and `docker build`, and with `--binaries` `dist` and `apt` before
  them, passing `--binaries` to `site`; the signing key is needed only with `--binaries`, and
  `--download` needs it.
- `simple-ca serve --site DIR` refuses a directory without `docs/index.html`, serves `/downloads/`
  and `/apt/` and shows the introduction with the two buttons on the index page only when the site
  has `downloads/` and `apt/`, looked for on each request.
- `simple-ca serve --site URL` requests `URL/downloads/` once at start and links Downloads and Apt
  below the pages only when it answers 200 OK, with a `serve.warning` when it cannot tell.

## 1.37.1

fix: the pages of the guides, the downloads and the apt repository that simple-ca serve --site
serves take the colours of the theme.json of the root CA.

- `simple-ca serve --site DIR` writes the colours of the `theme.json` of the root CA as the
  stylesheet `/assets/theme.css`, read on each request, and the pages of `./build.py site --serve`
  load it, so `/docs/`, `/downloads/` and `/apt/` follow the theme of the other pages; a site
  written before 1.37.1 is written again with `./build.py site --serve`.

## 1.37.0

feature: the guides, the release archives and the apt repository are a web site that ./build.py site
writes, which simple-ca serve --site serves or links, and serve drops --docs, --downloads
and --packages.

- `./build.py site [--serve] [DEST]` writes the site to `site/` or DEST: the guides in `docs/`, the
  release archives of `dist/` with their sum files and their page in `downloads/`, and the apt
  repository of `apt/` with its setup page in `apt/`. Without `--serve` its links are relative and
  `index.html` describes simple-ca with the buttons Downloads and Apt Repository, for a web server
  of its own; with `--serve` it is the site of `simple-ca serve --site`.
- `simple-ca serve --site DIR` serves `/docs/`, `/downloads/` and `/apt/` from a site of `./build.py
  site --serve`; the index page of the root CA shows the description of simple-ca with the two
  buttons, and its header starts with Documentation.
- `simple-ca serve --site URL` links the guides, the downloads and the apt repository of a site on
  another web server below every page, as Documentation, Downloads and Apt.
- `site` of the `serve` section of `simple-ca.json` sets the site of `serve`; a relative directory
  is one of the root CA directory.
- `serve --docs`, `--downloads` and `--packages` are removed, the executable no longer carries the
  guides, and the Documentation link of the pages opens in the same tab.
- The image `simple-ca-full` is no longer built: `./build.py docker build` and `docker push` lose
  `--full`.
- `./build.py docs` and `./build.py sums` are removed; `./build.py check` checks the links of the
  guides, `./build.py publish` runs `dist`, `apt`, `site` and `docker build`, with `--serve` for
  `site`, and loses `--full` and `--glob`, and `./build.py clean` removes `site/`.
- MIGRATIONS.md describes the upgrade to 1.37.

## 1.36.0-3

fix: a tag x.y.z-N is built and adds its Debian packages to the release vx.y.z, so 1.36.0-3
publishes 1.36.0 with the Debian packages that failed to build.

- release.py tags an entry `x.y.z-N` as `vx.y.z-N`, as it tags `x.y.z`.
- The release workflow builds every tag and adds its files to its release, `vx.y.z` for a tag
  `vx.y.z-N`: it creates the release when it does not exist, and else uploads each archive and
  Debian package the release does not have, replacing none. The archives and programs of a tag
  `vx.y.z-N` are `x.y.z`, and its packages `x.y.z-N`.
- `./build.py dist`, `dist --download` and `docker build` name the archives and version the programs
  `x.y.z` for an entry `x.y.z-N`; `dist --download` reads the release `vx.y.z` and asks for the
  packages `x.y.z-N` instead of `x.y.z-N-1`; the images stay tagged `x.y.z-N`.
- The `simple-ca` and `simple-ca-lite` Debian packages build again with their guides, `systemd.md`
  and `simple-ca-lite.md`.

## 1.36.0-2

fix: the Debian packages build again, with their guides taken from docs/ of the repository.

- The `simple-ca` and `simple-ca-lite` Debian packages install their guides, `systemd.md` and
  `simple-ca-lite.md`, again; their build failed in 1.36.0, so 1.36.0 has no Debian packages and no
  release.

## 1.36.0

update: simple-ca keeps all of its files through simple-storage, with copy-on-write writes, locks
that name their holder and new files that get the owner of their directory, serve stops on Ctrl-C
and SIGTERM by finishing its requests, serve makes CRLs at the new /api/crl for crl create --ca-url,
the federation settings of a CA move to federation-config.json, simple-ca-wif makes no token,
request-token reads request-token.env, /help/ is an HTML page, serve --docs serves the guides as
HTML pages, sessions start with simple-ca console and times are shown in local time.

- Every file simple-ca, simple-ca-lite and serve write in a CA tree is written to `NAME.tmp` under
  the lock `NAME.lock` and then replaces the file, keys, certificates, `newcerts/`, `ca_bundle.pem`,
  PFX files and the audit log included.
- A lock file names the process and host that hold it, and the error of a lock that is not released
  within 10 seconds names them; a lock file left by a killed process is taken over at once.
- A lock file gets the mode of the file it locks, and new files and directories get exactly their
  mode whatever the umask, and the owner and group of their directory when the account may give
  them.
- A file whose owner the account cannot keep, as a file of `serve` changed by another account that
  is not root, is no longer written in place: the write fails with a permission error.
- A setup code, a one-time secret and a token change are checked and written under one lock, so a
  code or a secret is used once also when sent in several requests at once or while a command
  changes the tokens, and two `cert create` of one name make one certificate.
- A CRL is made under the lock of `crl.pem`; a new `crl.crl` or `ca_cert.crt` gets the mode of its
  PEM file and the owner of the CA directory.
- The CA directory may be a symbolic link and is resolved first, as are `--cert-dir` and the
  directory of a certificate given to `cert pfx`; a symbolic link beneath it, a file or an issuing
  CA, stops a command with an error naming it, and a `crl.crl` or `ca_cert.crt` that is a link is no
  longer written through or replaced.
- simple-ca-convert writes and renames files plainly, with no lock and no recovery of an interrupted
  run, for a tree backed up first; it shows what it converts and asks on a terminal, needs `--yes`
  without one, and refuses a JSON database beside `index.txt`.
- `serve` stops on Ctrl-C and `SIGTERM` (`systemctl stop`) by closing its port, waiting up to 60
  seconds for the requests in progress, then for its ACME validations and a removal of expired
  tokens, and logs `serve.stop` and exits 0; a second Ctrl-C ends it at once.
- `serve` makes the CRL of a CA at `/api/crl` and `/NAME/api/crl`, and with `all` those of every CA,
  for a token of the new scope `crl`; `crl create --ca-url` makes the call from a machine without
  the CA directory, with the token of `SIMPLE_CA_TOKEN` or `--token-file`.
- `crl create --days 0` uses `days.crl` of `simple-ca.json`, else 30, as `crl create` without
  `--days` does.
- The issuer and the token types of the JWTs of workload identity federation are set in
  `federation-config.json` of each CA directory, root or issuing CA, instead of `federation` of
  `simple-ca.json`, which is no longer read and makes simple-ca.json refused as an unknown setting;
  the issuer is an https URL without a query or a fragment, which may name no real host, used as it
  is, `ca_publish_base_url` and `/NAME` without it, and a CA whose issuer is not such a URL issues
  no JWTs and has no discovery document or key set at `serve`.
- The token page of `serve` shows the token types of the CA shown.
- `simple-ca-wif google setup` takes the issuer from the CA and no longer has `--issuer`, and writes
  the token type into `federation-config.json` of the CA alone; it needs no CA key.
- `simple-ca-wif google machine` reads no CA directory and makes no token: it takes `--project`,
  `--pool`, `--provider` and `--ca-url`, grants the access, writes `request-token.env` and prints
  the `simple-ca token create` command for the CA host; `--ca-dir`, `--type`, `--valid`, `--host`,
  `--network` and the `--otc` options are gone.
- `request-token` reads its settings from `request-token.env`, lines `NAME=VALUE` with the names of
  its environment variables, such as `SIMPLE_CA_URL` and `SIMPLE_CA_TOKEN_FILE`, which a systemd
  unit can load with `EnvironmentFile=`; `federation.json` is no longer read, so a machine moves its
  settings into `request-token.env`.
- `token issue` refuses a CA with an ML-DSA key before it looks for an issuer.
- simple-ca and simple-ca-lite no longer look for the `index.txt` of `openssl ca` and refuse no CA
  tree for it: a CA directory of a version before 1.34 without `certificates-db.json` is taken as a
  CA without certificates, so such a tree is converted with `simple-ca-convert` before the first
  command.
- MIGRATIONS.md of the repository holds the steps from an earlier version, the move of the
  federation settings, of `federation.json` and of the earlier lock files to 1.36 among them, and
  the guide of `simple-ca-convert`, which is no longer a page of `serve --docs`.
- `serve --docs` serves the guides of `docs/` as HTML pages at `/docs/`, in the style of the other
  pages, each with the menu of the guides, in the order of the documentation list of the README, and
  the outline of its sections, with the section in view marked, beside it and in view while it
  scrolls, and a copy button on each block of commands, and `/docs/` showing Usage; the
  "Documentation" link of the pages leads there. `./build.py docs` compiles the pages with
  `tools/docs-html`, and `./build.py`, the release workflow, the Debian packages and the container
  image build `serve` with them; `serve --docs` does not start in an executable built with `go
  build` alone.
- The `/help/` page of `serve` is an HTML page in the style of the other pages, whose commands hold
  the URL of the server it is read from and have a copy button each; "Signing help" opens it in the
  same tab, as "Apt" opens the apt page, and every `serve` has it, also one built with `go build` or
  `go install`.
- `./build.py assets` is gone: building simple-ca, its container image and its Debian packages
  downloads no browser files of serve-markdown, and the repository no longer has
  `serve-markdown.yaml` and `.serveignore`.
- Times are shown in local time: the commands, as `cert list`, `cert show`, `ca show`, `token list`,
  `token describe`, `secret list`, `crl create` and simple-ca-trust, in the time zone of `TZ` or the
  system, and the pages of `serve` in the time zone of the browser, as `2026-12-13 14:05:00 CET`,
  with UTC on a page read without scripts; `audit list` prints the records with their times in local
  time, as `time=2026-11-03T21:39:18.913+01:00`, and takes the dates of `--since` and `--until` as
  local dates; the files, the audit log, the API and `--json` keep UTC.
- A session of commands starts with `simple-ca console`, on the CA of its `--ca-dir`, else of
  `SIMPLE_CA_DIR` or the working directory, at a prompt or as a script from stdin; `simple-ca`
  without arguments prints its usage, so a script run as `simple-ca < FILE` runs as `simple-ca
  console < FILE`.

## 1.35.3

fix: CHANGELOG.md entries are written by changelog.py and released by release.py, a release sets the
version of the Claude Code plugin, and build.py install takes a target directory.

- `./changelog.py --add-entry` and `--modify-entry` write the entries of `CHANGELOG.md`, in place of
  the same options of `./release.py`, which releases the newest entry as before and leaves its
  heading without a date.
- A release that commits the entry sets the version in `claude/.claude-plugin/plugin.json` to the
  version of the entry.
- The README names the Claude Code plugin in `claude/` and the command that installs it from this
  repository as its marketplace.
- `./build.py install DIR` unpacks the newest archives of `dist/` for the host into `DIR`, created
  when missing, in place of `bin/`.
- The `simple-ca` skill of the plugin holds for every 1.35.x release and looks at `CHANGELOG.md`
  only from 1.36.0 on, and it describes the `CERT` selection by serial and in a session, the
  validity of an issuing CA, the copies of `ca create --force`, the hold of refused clients, the
  `--force` of a token file, the URL of `token-setup`, the options of the Go `request-cert`, the
  fields of `/api/self-cert`, `token describe --local` of an ML-DSA CA, the preparation of
  `simple-ca-convert`, and the roles and issuer of `simple-ca-wif google` as simple-ca does.
- `build.py`, `release.py`, `changelog.py` and `examples/request_cert.py` pass `check=False` to
  every `subprocess.run` and check the exit status themselves, as before, and `build.py` writes no
  `__pycache__`.

## 1.35.2

fix: cert show, cert revoke and cert pfx select a certificate by the {name} of {name}_cert.pem, a
file name or a serial number, as cert list shows it, in simple-ca, its interactive session and
simple-ca-lite.

- The `CERT` argument of `cert show`, `cert revoke` and `cert pfx` is a certificate file, a file
  name in the CA directory, the `{name}` of `{name}_cert.pem` in the CA directory, or a serial
  number in hex of any letter case; a serial selects the `{name}_cert.pem` holding the certificate,
  else its copy in `newcerts`.
- `cert show` has the option `--ca-dir`, and in a session it selects the certificates of the active
  context.
- `cert pfx` of a certificate without `{name}_key.pem` beside its `{name}_cert.pem` fails with an
  error naming the file.

## 1.35.1

fix: the development builds of build.py build and trust report the version git describe names once
the newest CHANGELOG.md entry is tagged, and the sources are gofmt clean for the release workflow.

- After the newest entry is tagged, `./build.py build` and `trust` for `linux/*` give the Go
  programs the version of `git describe --tags --dirty`, such as `v1.35.0` or `v1.35.0-2-g1a2b3c4`,
  in place of `dev`.
- The release workflow passes its gofmt check again; v1.35.0 was not released because of it.

## 1.35.0

update: simple-ca keeps its tokens, secrets and OIDC profiles in their JSON files alone, the
PostgreSQL tables, the database section of simple-ca.json and the database commands are removed, and
the README shows the current index page of serve.

- The tokens, the secrets and the OIDC profiles are kept in `tokens-db.json`, `secrets-db.json` and
  `oidc-users.json` of the CA directories alone; simple-ca no longer connects to PostgreSQL, and the
  `SIMPLE_CA_DB_*` variables are not read.
- The commands `database setup` and `database migrate`, the `database.migrate` audit event and the
  Database page of the documentation are removed.
- The `database` section of `simple-ca.json` is no longer a setting, and a `simple-ca.json` that has
  it is refused as one with an unknown setting. Before the upgrade, remove the section and bring the
  data back to the files: rename each `tokens-db.json.migrated`, `secrets-db.json.migrated` and
  `oidc-users.json.migrated` back to its name, or write the file from its table.
- A `.migrated` file beside a missing one is no longer an error: the tokens, secrets or profiles of
  that CA read as none.
- `demo_ca.png` of the README shows the index page of serve as it is now, with the sign form links,
  the Apple trust profile and the Login button.

## 1.34.3

fix: the list of a chooser inside a card or another element that clips is shown whole, such as the
key types of Get my certificate.

- A chooser of the pages of serve inside an element that clips its overflow, such as the card of Get
  my certificate and Sign a certificate request, opens its list in the window, below the chooser or
  above it, as in a dialog; a scroll of the page or a resize of the window closes it.

## 1.34.2

fix: a key made for a certificate has the type of the key of the CA that signs it, also in
request-cert, the example clients and for an issuing CA, and they and the certificate page offer the
key type.

- `ca create --issuing-ca` without `--key-type` makes a key of the type of the key of the root CA; a
  root CA without it stays RSA 4096. The `ca.create` audit record names the type of the key made.
- `request-cert` makes a key of the type of the key of the CA that signs the certificate, read from
  `ca_cert.pem` of the CA URL, or of the new `--key-type rsa|ec|mldsa65`, in place of an EC P-256
  key; with `--oidc` and `--oidc-device` it reads the CA of the certificate the token answer names.
- `examples/request_cert.py`, `examples/request-cert.mjs` and `examples/request-cert.sh` make their
  key the same way and take `--key-type`; an ML-DSA-65 key needs OpenSSL 3.5 or later. An issuing CA
  the server does not have is the error `SERVER has no issuing CA NAME`, as with request-cert.
- The answer of `POST /api/oidc-token` of a profile that gives a certificate has `certificate_ca`,
  the CA that signs the certificate.
- The dialog Create a certificate of the certificate page has a key type picker, the type of the CA
  key by default, and `POST /certificates/api/certs` takes `key_type`.

## 1.34.1

fix: the simple-ca package and release archives install simple-ca-convert, so a CA tree is converted
without a Go toolchain.

- The Debian package `simple-ca` installs `/usr/bin/simple-ca-convert`, and the archive
  `simple-ca-X.Y.Z-<goos>-<goarch>` holds `simple-ca-convert`; the package and archive of
  simple-ca-lite do not.
- The message of a CA tree that is not converted names `simple-ca-convert --ca-dir DIR`, and its
  usage is `simple-ca-convert [--ca-dir DIR]`.

## 1.34.0

feature: a CA keeps its certificates in certificates-db.json and its CRLs in crl-db.json, in place
of the index.txt and crlnumber of openssl ca, and simple-ca-convert converts an existing CA tree.

- `certificates-db.json` holds a record of each certificate in the order of issue: serial, status
  `valid` or `revoked`, expiry, revocation time and reason, subject, the subject key identifier as
  `keyid` and the SHA-256 of the public key as `key_sha256`; the times are RFC 3339 in UTC.
- `crl-db.json` holds a record of each CRL made: its number, `issued`, `next_update` and the number
  of revoked certificates; the next CRL gets the highest number plus one.
- The locks are `certificates-db.json.lock` and `crl-db.json.lock`; `ca create --force` keeps
  `SERIAL-certificates-db.json` and `SERIAL-crl-db.json`.
- simple-ca and simple-ca-lite refuse a CA tree in which a CA directory holds `index.txt` and no
  `certificates-db.json`, and name the command that converts it.
- `simple-ca-convert`, in `src/cmd/simple-ca-convert`, is run from the source with `go run
  simple-ca-convert.go [--ca-dir DIR]` and needs no OpenSSL; it writes both JSON files of every CA
  of the tree, renames `index.txt`, `index.txt.attr` and `crlnumber` to `NAME.converted` and removes
  `openssl.cnf`. No package or archive holds it.
- `ca create --write-conf` and `openssl.cnf` are removed; `cert revoke` records the reasons
  `unspecified`, `keyCompromise`, `CACompromise`, `affiliationChanged`, `superseded` and
  `cessationOfOperation`.
- The new guide Converting an openssl ca directory describes `simple-ca-convert`, and Directory
  layout describes both databases.

## 1.33.0

feature: simple-ca-trust adds a root CA alone, verifies the issuing CAs against it, asks to confirm
its fingerprint, and downloads the CAs from serve with --ca-url.

- simple-ca-trust finds the root CA by its key identifiers and no longer verifies it with itself, so
  Windows and macOS add a valid self-signed root CA, also alone, without issuing CAs.
- Each issuing CA must have the root CA's subject key identifier as its authority key identifier and
  is verified with the root CA as its only trust anchor; a refused CA is reported with the reason
  the platform gives.
- `add` prints the fingerprint of the root CA and asks `Add this root CA? [y/N]`; `--fingerprint`
  replaces the question for scripts.
- `--ca-url URL` downloads `ca_bundle.pem` from `serve` instead of `--ca-dir` or `--file`, and
  `--insecure` skips the verification of the server's TLS certificate.

## 1.32.0

feature: serve offers the CA bundle as an Apple configuration profile at /trust.mobileconfig, which
installs the trust of the CAs on iPhones, iPads and Macs.

- `/trust.mobileconfig` holds the certificates of `ca_bundle.pem`, the root CA as a root certificate
  payload and each other CA as an intermediate one, as `application/x-apple-aspen-config`; the
  profile is not signed.
- Its identifiers and UUIDs come from the keys of the CAs, so every download is the same file and a
  root CA reissued with the same key updates the installed profile.
- The index page links it as Apple trust profile, next to the P7B and PEM bundle.

## 1.31.0

feature: a CA with an ML-DSA-65 key signs its api tokens with ML-DSA-65, and refuses JWTs of token
types.

- The tokens of an ML-DSA CA are ML-DSA-65 JWTs of RFC 9964, whose kid is the thumbprint of its key
  as an AKP JSON Web Key; the signing API, the pages and `token describe --ca-dir` verify them.
- `token create --federate-type`, `token issue`, `/api/federation-token`, `token jwks` and
  `simple-ca-wif google setup` refuse a CA with an ML-DSA key, since Google STS verifies RS256 and
  ES256 alone, and Entra ID RS256; `serve` answers its discovery document and JWKS with 404 Not
  Found, so `token describe --local` cannot check its tokens.
- The ACME server answers a request signed with an algorithm other than RS256, ES256, ES384, ES512
  or EdDSA with `badSignatureAlgorithm`.

## 1.30.0

feature: a CA and a certificate can have a post-quantum ML-DSA-65 key, with --key-type mldsa65.

- `ca create --key-type mldsa65` makes a root or issuing CA with an ML-DSA-65 key, which signs its
  certificates and CRLs with ML-DSA-65; RSA, EC and ML-DSA CAs can sign each other.
- `cert create --key-type mldsa65` makes a certificate with an ML-DSA-65 key, the default under an
  ML-DSA CA; its key usages are only those an ML-DSA key can have.
- ML-DSA-65 keys are read, encrypted and decrypted like the other keys, `cert pfx` and the
  certificate pages bundle them in PKCS#12, and `openssl.cnf` of an ML-DSA CA works with `openssl
  ca` of OpenSSL 3.5 or later.
- The certificate page of a signed-in user generates an ML-DSA-65 key with `"key_type": "mldsa65"`,
  offered as ML-DSA-65 in its key type list.
- `ca show` and `cert show` name the key ML-DSA-65, and the audit record of `ca create` has
  `key_type=mldsa65`.
- `ca create --csr` with `--key-type` compares the key of the request with every key type, and its
  error names the key, such as ECDSA P-256.

## 1.29.2

fix: the certificate of an Ed25519 or ML-DSA key has only the key usages such a key can have.

- A request with an Ed25519 or ML-DSA key, signed by `cert sign`, the signing API, the signing form,
  the certificate page of a signed-in user or ACME, gets only `digitalSignature`,
  `contentCommitment`, `keyCertSign` and `cRLSign` of the usages of its type and `--ku`, without
  `keyEncipherment`, `dataEncipherment` or `keyAgreement`.
- A type and `--ku` whose key usages leave none for the key are refused, also for an EC key.
- The serve guide says that HTTPS uses the hybrid post-quantum key exchanges of Go, X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024, and how `GODEBUG` turns them off.

## 1.29.1

fix: the Refresh and Settings buttons of the token, certificate, audit and secret pages follow the
signed-in user and Sign out.

- The top of the pages shows the signed-in user, Sign out, Refresh and the Settings gear, in this
  order.

## 1.29.0

feature: the token, certificate, audit and secret pages have a Refresh button and settings that
refresh them automatically, every minute by default.

- Refresh, beside the signed-in user, loads the CAs and the list of the page again, keeping the CA,
  the search, the filters and the columns.
- Settings turns the automatic refresh on or off and chooses its interval, 30 seconds, 1, 2, 5 or 10
  minutes; it is on, every minute, until changed, and the browser keeps it for all the pages and
  tabs.
- The automatic refresh waits while a dialog or a chooser is open, while the login dialog asks for a
  token, and while the tab is hidden.

## 1.28.3

fix: the releases have no darwin-amd64 archives, and build.py builds macOS for darwin/arm64 only.

- The release workflow, build.py dist --all and dist --download leave out darwin/amd64: the archives
  are those of linux and windows for amd64 and arm64, and of darwin for arm64.
- build.py build, trust, test, check, clean and assets refuse the platform darwin/amd64; the macOS
  simple-ca-trust is built for darwin/arm64 only.

## 1.28.2

fix: release.py tags a local release with a lightweight tag and a public one with an annotated tag,
whose notes hold the entries since the last public release.

- release.py without --push makes the lightweight tag vX.Y.Z of a local release; --no-tag makes a
  release without a tag.
- release.py --push makes the annotated tag of a public release, in place of the lightweight tag of
  a local one; its notes hold the entries since the last annotated tag, those of the local releases
  included.
- release.py without --push asks origin for nothing.

## 1.28.1

fix: build.py publish --full builds the files of simple-ca-full and --download downloads them from
GitHub, whether the entry is tagged or not.

- build.py dist builds the archives, and with --dpkg the Debian packages, also for a tagged entry;
  dist --download downloads the archives of every platform and the Debian packages of both
  architectures from the GitHub release instead.
- build.py publish --full builds the archives of every platform, without --all; publish --download,
  which takes the same directories and platforms, downloads the files of the GitHub release. The two
  exclude each other.
- The errors of simple-ca-full name the image instead of --full.

## 1.28.0

feature: token describe reads the file of a JWT as its argument, describes JWTs of any origin, asks
serve with --ca-url or checks with its JWKS with --local, and prints JSON with --json; the former
option names are removed.

- token describe FILE describes the JWT in FILE without a CA; an argument with a . or a / is a file,
  any other the name of a token. --token-file is removed.
- token describe of a file or --stdin describes any JWT, such as one of token issue or an ID token
  of another issuer, by its issuer, subject, audience, ID, status, times, other claims, algorithm
  and key ID; --ca-dir and --ca-bundle check its signature.
- token describe --ca-url URL has serve at URL describe the token, with its entry and the CA of the
  server that signed it.
- token describe --ca-url URL --local checks the signature with the JWKS of the CA of URL and
  describes the token from its JWT, without sending it.
- token describe --json prints the description as JSON.
- POST /api/token-describe answers with the CA, the status and the token; the page Describe a token
  shows what it answers.
- token describe of input that is not a JWT says the input is not a JWT.
- ca create --ca-publish-base-url and token create --type, the former names of --ca-url
  and --cert-type, are removed.

## 1.27.0

feature: a session prints the help of a group or a command, completes option names, and takes use
for context use.

- help GROUP lists the commands of a group and help GROUP COMMAND prints the options of a command as
  NAME=VALUE in a session; Tab completes the group and the command after help.
- Tab completes the option names of a command as NAME=, and after context set and context add those
  of every command; ca-dir and former option names are left out.
- use is the short form of context use in a session, with the issuing CAs completed after it.

## 1.26.0

feature: the OIDC claim settings are lists only, and simple-ca-mini is removed.

- user_claim, groups_claim, roles_claim, email_claim and name_claim of the oidc section of
  simple-ca.json are lists only; a single string, such as "groups_claim": "groups", is refused and
  has to become ["groups"].
- simple-ca-mini.py, its guide and its systemd unit simple-ca-mini.service are removed.

## 1.25.2

fix: the colours of theme.json take effect in the browser.

- The colours of theme.json replace the built-in ones on the pages of serve and in the web UI, where
  the built-in ones took precedence.

## 1.25.1

fix: the files that change are synced to the disk and keep their owner, and locking, setup code and
migration gaps are closed.

- tokens-db.json, secrets-db.json, acme.json, index.txt and simple-ca.json are synced to the disk
  and keep their mode, owner and group when written; a new crl.pem gets mode 0644 whatever the
  umask.
- Several serve on one CA directory keep the ACME accounts and orders of each other.
- A CRL is made from index.txt read under its lock.
- A setup code is used up before the certificate it signs is stored, so a failed save no longer
  leaves it usable after the certificate is recorded.
- A .migrated file with no database table named is an error, in place of an empty database.
- The documentation says not to run openssl ca while simple-ca changes the same CA, and lists the
  lock files.
- The tests run the certificate commands with simple-ca and simple-ca-lite and compare their output,
  files and audit records.

## 1.25.0

feature: ca create re-creates a CA certificate with the same key and signs the CA of an external
authority.

- ca create --recreate signs a new certificate for the root CA or an issuing CA with the key it has,
  also with another path length.
- ca create --csr signs the CA certificate of an external CA for a certificate signing request, into
  a directory of the root CA.
- A directory under the root CA with a ca_cert.pem and neither ca_key.pem nor index.txt is an
  external CA. Its certificate is only shown and published; every other command with it is an error.
- ca create stops with an error when a file it would create exists, in place of skipping the CA; ca
  create --force replaces the CA with one of a new key.
- Replaced CA files are kept as copies named after the serial number of the replaced certificate.
- The audit record ca.create gives the path length and the serial number; ca.recreate is a new
  record.

## 1.24.14

update: the control scripts build.py and release.py are Python, in place of build.mjs and
release.mjs.

- ./build.py and ./release.py replace ./build.mjs and ./release.mjs; they need Python 3.9 or later,
  and Node.js is no longer needed to build.
- The help of build.py and its messages for a wrong command line are those of argparse, and the
  options follow the action.
- The glob of build.py sums is a pattern of fnmatch, with *, ? and [...].
- The release workflow runs the build actions with Python.

## 1.24.13

fix: a test of request-token is gofmt clean, so the build of the release passes.

- The release carries the Google credential file fix of 1.24.12, whose build failed the formatting
  check.

## 1.24.12

fix: the Google credential file has paths that the Python libraries and gcloud read on Windows.

- request-token google-cred-config writes the paths of the credential file with / on Windows, in the
  command of the source executable and in the file of the source file.
- A path with a space in the command of the source executable is in double quotes, on every system.

## 1.24.11

update: build.mjs docker has the subcommands build and push, and build does not push.

- build.mjs docker takes the subcommand build or push; docker alone is refused.
- build.mjs docker build loads the images into the local image store and has no --push.
- build.mjs docker push tags the built image of the version for --registry and pushes it without
  building; --full pushes simple-ca-full too.
- build.mjs publish --push builds the images and then pushes them as docker push does.

## 1.24.10

fix: the programs say plainly that a file already exists, and overwrite it with --force.

- request-token api and google-cred-config, request-cert, token-setup, simple-ca-wif google machine
  and cert pfx refuse an existing file with a message that names it and --force.
- The new option --force of these commands, of the request-cert examples and of cert pfx of
  simple-ca-mini.py overwrites the file; an existing key or token stays when a request fails.
- request-cert and its examples refuse an existing key before they use a setup code, so the code is
  not lost.

## 1.24.9

fix: the certificates name the DER files of the CRL and the CA certificate, as RFC 5280 requires,
and the CA directory holds both.

- The CRL Distribution Point URL of new certificates and issuing CAs, and of the openssl.cnf that ca
  create --write-conf writes, ends in crl.crl, which serve answers in DER, in place of crl.pem.
- ca create and crl create also write ca_cert.crt and crl.crl, the CA certificate and the CRL in
  DER, so that a web server can publish them without serve. A CA made earlier gets both at its next
  crl create.
- A ca_cert.crt or crl.crl that is a symbolic link to a PEM file is replaced by the DER file, and
  the PEM file stays as it is.
- Certificates issued earlier keep their crl.pem URL, which serve still answers in PEM.
- The signing API guide no longer asks to remove the lock file of a killed process by hand.

## 1.24.8

fix: a killed process no longer leaves a CA locked, crl.pem is replaced at once, and every issued
certificate is kept by its serial in newcerts.

- The locks of `index.txt`, `tokens-db.json` and `secrets-db.json` are locks of the operating
  system, released when the process ends, so a lock file left behind, one of an earlier version
  included, blocks nothing. The programs that work on a CA directory at the same time need to be of
  this version or later.
- `crl create`, `ca create` and the certificate page make one CRL of a CA at a time, under
  `crlnumber.lock`, so each CRL gets its own number; they need write access to the CA directory.
- `crl.pem` and `crlnumber` are replaced by new files, which keep the mode, owner and group; an
  account that cannot give them the owner or group writes them in place.
- Every certificate recorded in `index.txt` is also written to `newcerts/SERIAL.pem` of its CA,
  without a key, and the certificate page shows it when no other file holds it.
- The name `newcerts` is refused for an issuing CA.
- `openssl.cnf` names `newcerts` as `new_certs_dir`; `ca create --write-conf` writes it again for a
  CA that exists.

## 1.24.7

fix: serve --docs has the updated guides, and release.mjs leaves the changelog headings alone.

- The Google Cloud guide of workload identity federation in `serve --docs` has the section "Without
  serve", and its numbered steps are under the heading "By hand".
- The development guide in `serve --docs` describes the entry options of `release.mjs`, `--push` to
  `origin`, and the GitHub release workflow alone.
- `release.mjs` no longer adds the date and time to the heading of a released entry.

## 1.24.6-2

update: release.mjs writes the changelog entries, and the Google Cloud guide is updated.

- The Google Cloud guide of workload identity federation has a new section, "Without serve", in
  which the CA host signs the JWT with `token issue`, `gcloud` signs in with a credential file of
  that JWT, and a Python script of the Google SDK confirms the access.
- The numbered steps of the Google Cloud guide are under the heading "By hand", beside "With
  simple-ca-wif".
- `release.mjs --add-entry` and `--modify-entry` write the entries of `CHANGELOG.md`.
- A release adds its date and time to the heading of its entry.
- `release.mjs` works on the Git repository of the current directory.
- `release.mjs --push` takes no remote name and publishes on `origin`; `--push REMOTE` and `--push
  all` are gone.
- The Gitea workflow, `.gitea/workflows/build.yml`, is removed: no release is built on Gitea.

## 1.24.6

fix: the dialogs of the pages keep a margin on phones, and the buttons of the login dialog wrap
instead of leaving the screen.

- On phones, the dialogs of the index, token, certificate, secret and audit pages leave 1rem on
  each side instead of touching the edges of the screen.
- The buttons of the login dialog wrap to a second line when they do not fit, so "Login with
  token" stays visible next to an OIDC login button.

## 1.24.5

fix: the index page shows its CAs as stacked rows on phones and tablets, and the page headers keep
the signed-in token readable on phones.

- Below 1024 pixels, each CA of the index page is a stacked row of its name, role and Info button,
  its expiry and its sign form link, in place of a table whose sign form link column was broken
  into short lines and pushed out of view.
- On phones, the signed-in token and the Sign out button of the index, token, certificate, secret
  and audit pages are below the title and the links instead of in a narrow column beside them.

## 1.24.4

fix: the link to the secret page comes before the link to the audit log, which is always the last.

- The headers of the index page and of the token, certificate, secret and audit pages, and the
  links of `/api/links`, list "Secrets" before "Audit log", which is the last link.

## 1.24.3

fix: the pages of serve load Tailwind CSS after the style of their theme, so they no longer show
unthemed when the page arrives in parts.

- Every page loads the browser build of Tailwind CSS after the style of its theme colours, so its
  first build reads the whole style; a page could show without its theme, with the error
  "Missing closing } at :root[data-theme="dark"]" in the browser console.

## 1.24.2

fix: the page "Get a secret" is served at /get-secret, and its API at /api/get-secret.

- The page "Get a secret" moves from `/secret-get` to `/get-secret`, and the API showing a secret
  from `POST /api/secret-get` to `POST /api/get-secret`.

## 1.24.1

fix: the name of the signed-in token on the index page opens the dialog of its attributes, as on
the token, certificate, audit and secret pages.

- "Signed in as NAME" on the index page is a button opening the dialog of the attributes of the
  token, as on the pages of `serve --webui`.
- `/api/links` answers a valid token with its attributes in `user_token`, as the token page lists
  a token.

## 1.24.0

feature: one-time secrets, created by tokens of the new scope secrets on the secret page, its API
or with simple-ca secret, are shown once to the holder of their code on the page Get a secret.

- The scope `secrets` opens the secret page `/secrets/` of `serve --webui`, which lists, creates
  and revokes the secrets of a CA, and its API below `/secrets/api/`; `*` stands for it.
- A secret is a value of up to 16 KiB with a one-time code, valid from 1 second to 30 days, 1 day
  by default, and usable from the networks given, any without them.
- The page `/secret-get`, "Get a secret" beside "Set up a token", and `POST /api/secret-get`
  show the value of the secret of a code once, and remove it; refused codes count as refused
  credentials.
- `simple-ca secret create`, `list` and `revoke` manage the secrets of a CA; `create` reads the
  value from `--file` or the standard input and prints the code.
- The secrets of each CA are kept in `secrets-db.json`, encrypted with a key derived from their
  codes, or in the PostgreSQL table of `database.secrets_db`, which `database setup` creates and
  `database migrate secrets_db` fills.
- The audit log records `secret.create`, `secret.get` and `secret.revoke`, without the values.
- `secrets` is no longer a name of an issuing CA, as the secret page uses that path.

## 1.23.2

fix: build.mjs builds with Docker alone, on the Docker context that --context forces, and its
container action for Apple's container CLI is removed.

- `./build.mjs container` is removed; `./build.mjs docker` and `publish` build the images, and
  `--prune` removes the older local images of Docker.
- `./build.mjs setup`, `apt` and `dist --dpkg` run Docker also on macOS, and `dist --dpkg` builds
  the Debian packages for the architecture of the Docker engine.
- `--context CONTEXT` of `./build.mjs setup`, `deb`, `apt`, `docker`, `dist` and `publish` runs
  their Docker commands on that Docker context in place of the selected one.
- `./build.mjs apt` copies the packages and the signing key into its container and the repository
  out of it, so it also builds the repository on a remote Docker engine, and removes the copy of
  the key in `.build/apt` and the container also when it fails.
- The Dockerfiles of the Debian packages copy `debian/` of `debian-package/` or
  `debian-package-lite/` with `COPY`, in place of moving it in a `RUN` step.

## 1.23.1

fix: build.mjs docker, container and publish take --prune, which removes the local images of the
older versions after the build.

- `--prune` of `./build.mjs docker`, `container` and `publish` removes from the local image store
  every tag of `simple-ca` and `simple-ca-full` whose image is not the one tagged `latest`, after
  the build; the registry keeps them.

## 1.23.0

feat: ca create --path-length makes a root CA of path length 2 and an issuing CA of path length 1,
whose tokens of the scope sign-ca have the CAs of another PKI signed at /NAME/api/sign-ca.

- `ca create --path-length N` sets the path length of the CA certificate: 1 by default or 2 for
  the root CA, 0 by default or 1 for an issuing CA, 1 only under a root CA of path length 2. In a
  session it is `path-length=N`.
- The token scope `sign-ca`, given by `token create --scope sign-ca`, also with `--otc`, and on
  the token page, is only for an issuing CA of path length 1; `*` does not include it. The token
  page offers it for such a CA alone, `GET /tokens/api/cas` marks it with `sign_ca`, and the list
  filters by it.
- `POST /NAME/api/sign-ca` takes a `sign-ca` token of the issuing CA `NAME` and a JSON body of
  `csr`, `name` and `days`, and signs a CA certificate of path length 0 for the key of the
  request, with the CN of the request as its subject, the key usages `keyCertSign` and `cRLSign`,
  the key identifiers and the AIA and CRL Distribution Point URLs of the issuing CA. It is stored
  and recorded as a certificate of `/NAME/api/sign` is, and the answer's `chain` holds the
  certificate, the issuing CA and the root CA.
- `token list` and `token describe` count the certificates of a `sign-ca` token.

## 1.22.3

fix: token describe --ca-bundle prints the Signature line as valid, of the CA that signed the
token, alone.

- The Signature line of `token describe --ca-bundle` names the CA that signed the token, without
  the note on `--ca-dir`.

## 1.22.2

fix: token describe checks the signature of a token of --token-file or --stdin with the CAs of
--ca-bundle, such as ca_bundle.pem, and names the CA that signed it.

- `token describe --ca-bundle FILE` checks the signature of the token of `--token-file` or
  `--stdin` against each CA certificate of `FILE` and names the CA that signed it, without the
  CA directory; `--ca-dir` of that CA still shows its limits and whether it was renewed, revoked
  or removed.

## 1.22.1

fix: the release builds again, with cmd_database.go formatted as gofmt formats it.

- The release workflow passes its formatting check, which `cmd_database.go` of 1.22.0 failed, so
  1.22.0 has no release archives or packages; 1.22.1 is that release.

## 1.22.0

feat: the tokens and the OIDC profiles can be kept in PostgreSQL tables named by the database
section of simple-ca.json, which database setup creates and database migrate fills from their
JSON files.

- The new `database` section of `simple-ca.json` names the `schema`, `public` by default, and
  the tables `tokens_db`, of the tokens of the root CA and its issuing CAs, and `oidc_users`, of
  the document of `oidc-users.json`. A table not named keeps its file.
- The connection is given by the `SIMPLE_CA_DB_*` variables, each the `psql` variable of the same
  name with `PG` in place of `SIMPLE_CA_DB_`, such as `SIMPLE_CA_DB_HOST`; the `PG*` variables
  and `~/.pgpass` are not read.
- `database setup` creates the schema and the tables that do not exist.
- `database migrate tokens_db` and `database migrate oidc_users` move the files to their tables,
  refused when a table already holds them, and rename each file to `NAME.migrated`; the
  migration is recorded in the audit log as `database.migrate`.
- A `tokens-db.json` or `oidc-users.json` left beside its table is named as not migrated, and is
  not read as an empty table.

## 1.21.5

fix: serve starts with an oidc-users.json it cannot use, reports it in the log and reads it as
missing, the audit log names the root CA as ca=/, and ./build.mjs publish runs dist, apt, sums
and docker.

- An `oidc-users.json` that is not valid JSON, has an unknown key or a profile or rule `serve`
  cannot use no longer stops `serve` from starting: it is reported as an `oidc.users` error in
  the log, at the start and at each sign-in, and no user gets a profile until it is fixed.
- A record of the audit log of the root CA has `ca=/` in place of `ca=""`, also in the journal
  and on the standard error of `serve`; `audit list --ca /` selects them, as `--ca ""` does.
- `./build.mjs publish` runs `dist`, `apt`, `sums` and `docker` in turn and takes their options:
  `--all`, `--key`, `--passphrase-file`, `--registry`, `--push`, `--full` with its directories,
  the platforms, and `--glob`, the glob of `sums`; `dist` always takes the Debian packages, as
  with `--dpkg`.
- `./build.mjs sums` without a directory writes the sum files of `dist/`.

## 1.21.4

fix: a user signed in with OIDC gets their own certificate with the token of the sign-in, of the
scope self-cert, at /self-cert and /api/self-cert, and request-cert --oidc takes the same way.

- The new scope `self-cert` gives the user certificate of the OIDC user a token was made for. The
  OIDC sign-in gives it to the token of a profile whose `certificate` names a `ca`, beside the
  scopes of `token`, and a profile of a certificate alone gives a token of `self-cert` alone.
  `token create`, the token page and `token.scopes` of a profile refuse it, and `*` does not
  stand for it.
- The OIDC sign-in records the profile, the verified email address and the name of the user in
  the token; `token describe` and the token page show them.
- `POST /api/self-cert`, in place of `/api/oidc-cert`, issues the certificate for a bearer token
  of `self-cert`, of the email address and the name the token records, and takes no ID token.
  The certificate is listed with the token.
- "Get my certificate", the page `/self-cert` in place of `/oidc-certificate`, uses the token of
  the sign-in on the index page and has no sign-in of its own; `/api/links` lists it, with
  `self_cert: true`, for a token of `self-cert`.
- `request-cert --oidc` and `--oidc-device` exchange the ID token of `cli_client_id` at
  `/api/oidc-token` for the token `NAME-cli` of the scope `self-cert` alone, valid for 10 minutes
  and replaced at their next sign-in, and request the certificate at `/api/self-cert` with it.
  An ID token of `cli_client_id` of a profile that gives no certificate is refused.

## 1.21.3

fix: the user certificate of an OIDC profile names its own CA, and only its users see
"Get my certificate".

- The `certificate` section of a profile of `oidc-users.json` takes `ca`, the CA that signs the
  certificates, an issuing CA or `""` for the root CA. Without it, the profile gives no
  certificate, which `serve` logs at startup. The `ca` of the profile names the CA of its token
  alone.
- "Get my certificate" is no longer linked for everyone: the index page shows it after an OIDC
  sign-in whose profile gives a certificate, and Sign out removes it. The signing forms no longer
  link to it, and `/api/links` does not list it.
- `/oidc-certificate` shows its form only after that sign-in in the browser tab, and asks for it
  otherwise; `/api/oidc-cert` refuses a profile that gives no certificate.
- `/api/oidc-token` adds `user` and `certificate`, whether the profile gives a certificate, to its
  answer. A profile of a certificate alone answers with the user and no token, in place of
  `403 Forbidden`, and leaves the ID token unused.
- The examples of `examples/oidc/` name the CA of the certificate in `certificate`.

## 1.21.2

fix: the key type of the page /oidc-certificate is chosen with the dropdown of the other pages.

- The key type of `/oidc-certificate` is the dropdown the signing forms and the token and
  certificate pages use, instead of the dropdown of the browser.

## 1.21.1

fix: ./build.mjs names the reason of a refused command line and of a failed command, and prints
each step it takes.

- A refused command line of `./build.mjs` prints its reason before the usage, such as
  `apt needs the signing key: give --key FILE or export SIMPLE_CA_GPG_KEY_FILE` for
  `./build.mjs apt` without the key.
- A command that fails during a build is named with its exit status, such as
  `go build failed with the exit status 2`.
- Every action prints its steps on stderr: `dist` the archives it builds and the release files it
  downloads from GitHub, `deb` and `dist --dpkg` each Debian package, `apt` the signing of the
  repository, `setup`, `docker` and `container` each image, `build` and `trust` each program,
  `test` and `check` each check, and `clean` what it removes. The download of the serve-markdown
  assets from GitHub is announced before it starts.
- The development and Docker guides export `SIMPLE_CA_GPG_KEY_FILE` and
  `SIMPLE_CA_GPG_PASSPHRASE_FILE`, which `./build.mjs apt` reads from the environment, and the
  apt repository example runs `./build.mjs apt` with them alone.

## 1.21.0

feat: an OIDC user gets a user certificate named by the ID token, from the page
/oidc-certificate or from request-cert --oidc and --oidc-device.

- A profile of `oidc-users.json` takes a `certificate` section, with `types`, the certificate
  types it offers, built-in or of `simple-ca.json`, `days`, and `email_domains` of the email
  address. A profile with `certificate` and without `token` gives no token.
- `user_ekus` of `oidc-users.json` is the rule on the extended key usages of those types, of the
  nodes `require`, `allow`, `and`, `or` and `not`; without it, a type may have `clientAuth`,
  `emailProtection` and `codeSigning` alone. A type that does not meet it, has no extended key
  usage or has the server name rules is refused at startup.
- `POST /api/oidc-cert` issues the certificate of the profile of the user of an ID token for the
  public key of a CSR, or for a new key it returns in a PKCS#12 file with a password shown once.
  The CN comes from the name claim and the email address from the email claim; the subject and
  the extensions of the CSR are not used. An email address with `email_verified` false, or
  outside `email_domains`, is refused. `type` names one of the types of the profile; a profile
  of several types and a request without it get `409 Conflict` with the types.
- The page `/oidc-certificate`, linked from the index page and the signing forms, signs in and
  gets the certificate, with a generated key or an uploaded or pasted CSR, and asks for the type
  when the profile offers several.
- `request-cert --oidc SERVE_URL` signs in in the browser, which comes back to a port of
  127.0.0.1, and `request-cert --oidc-device SERVE_URL` with the device authorization grant; both
  write the key, the certificate and the chain, named by `--name` or the local part of the email
  address. `--type` names the type, and `--no-browser` prints the sign-in URL without opening
  the browser.
- `simple-ca.json` takes `oidc.email_claim`, `oidc.name_claim`, `oidc.cli_client_id`, the public
  client of `request-cert`, and `oidc.cli_scopes`. An ID token of that client gives a
  certificate and no token, and a claim path with `CLIENT_ID` reads the roles of the client the
  ID token was issued for.
- `GET /api/oidc` adds `cli_client_id`, `cli_scopes`, `email_claim` and
  `device_authorization_endpoint` when `oidc.cli_client_id` is set.
- The examples of `examples/oidc/` have a certificate profile and a client of `request-cert`.
- `./release.mjs`, `./build.mjs dist` and the Debian changelog of `./build.mjs` read the summary
  of an entry as a paragraph, its lines joined with single spaces, so a summary may be wrapped.

## 1.20.6

fix: ./build.mjs apt takes its key and passphrase files from environment variables.

- `./build.mjs apt` reads the signing key from `SIMPLE_CA_GPG_KEY_FILE` when `--key` is not
  given, and the passphrase from `SIMPLE_CA_GPG_PASSPHRASE_FILE` when `--passphrase-file` is not
  given.

## 1.20.5

fix: every URL is checked, untrusted values are quoted, and SIMPLE_CA_PRIVATE_GROUP_WRITE shares the private files.

- The messages, errors and status lines of all programs, the errors of the APIs and pages, and
  the ACME problems quote each value from outside the program, such as a name, a path, a URL,
  a serial, a certificate field, a request field or the answer of another service, as
  `"value"` with `\n`, `\t`, `\x1b` and `\"` escaped, instead of printing it bare or in `'...'`.
  A list of values is quoted item by item.
- The listings, `cert show`, `ca show`, `cert list`, `token list`, `token describe`,
  `audit list`, `context show`, the prompt of a session and `simple-ca-trust add`, `remove` and
  `list`, keep their layout and escape the characters of a value that are not printable, such
  as a line end or a terminal sequence, as `\n` or `\x1b`.
- `ca_publish_base_url` and `federation.issuer` of `simple-ca.json`, `ca create --ca-url`,
  `simple-ca-wif google setup --issuer` and `token-setup --url` take a URL of scheme and host
  with an optional port only, `federation.issuer` and `--issuer` an `https` one; a path, a query,
  a fragment, a user name or a port outside 1 to 65535 is an error. A `federation.issuer` that
  ended with `/NAME` of an issuing CA, which doubled `/NAME` in the JWTs and in `federation.json`,
  is refused.
- `ca create --ca-url` stores the URL without a trailing `/`.
- The `ca_url` of `request-token`, the `CA_URL` of `request-cert` and
  `simple-ca-wif google machine --ca-url` take the URL of the server, or that URL and `/NAME` of
  an issuing CA. A URL ending with `/api/sign` or `/api/federation-token` is no longer taken.
- `google machine --ca-url` must name the CA of `--ca-dir`, and the issuing CA must exist;
  `request-token` and `request-cert` report a 404 of `serve` as `SERVER has no issuing CA NAME`.
- `oidc.issuer`, the endpoints of its discovery document and the `token_uri` of a service account
  file of `simple-ca-wif` must be absolute `http` or `https` URLs with a host, and no user name or
  fragment.
- With `SIMPLE_CA_PRIVATE_GROUP_WRITE` set, the programs create the keys, `tokens-db.json`,
  `acme.json`, the audit log, the lock files and the PFX files with mode `0660`, and the issuing
  CA directories with mode `0770`, whatever the umask.
- Without it, the private files are `0600` as before, and new issuing CA directories are `0750`
  instead of `0755`.
- An existing file that is appended to or rewritten in place keeps its mode and owner.
- `src/Dockerfile.test`, which runs the test suite on Linux while an image builds, is in the
  repository.
- `build.mjs` reads its command line with `parseArgs` of `node:util`: an unknown option or an
  option without its value is refused with the reason before the usage, `--registry --push` is
  refused instead of taking `--push` as the registry, and `--` ends the options.
- `serve` reads and checks `--tls-cert` and `--tls-key` before it opens its port, so a refused
  certificate or key leaves the port free.
- The tests run every command of the seven programs, their exit codes, and every route of
  `serve`, also the ACME accounts and orders without lego; the Linux test run covers them too.

## 1.20.4

fix: simple-ca-wif google setup replaces the issuer of simple-ca.json with --issuer, and updates an existing provider.

- `simple-ca-wif google setup --issuer` replaces a different `federation.issuer` of
  `simple-ca.json` instead of refusing it, and prints `issuer ...: updated`.
- `simple-ca-wif google setup` updates the issuer, the keys and the attribute mapping of an
  existing provider that differ from those of the CA and `--attribute-mapping`, in one update,
  instead of refusing a provider with another issuer.

## 1.20.3

fix: simple-ca-wif reads the Application Default Credentials of gcloud from CLOUDSDK_CONFIG when it is set.

- Without `GOOGLE_APPLICATION_CREDENTIALS`, `simple-ca-wif google setup` reads the file of
  `gcloud auth application-default login` from the directory of `CLOUDSDK_CONFIG` when it is set,
  as gcloud writes it there, instead of `~/.config/gcloud`.

## 1.20.2

feat: build.mjs install unpacks the newest archives of dist/ over the programs of bin/.

- `./build.mjs install` unpacks the newest `simple-ca` and `simple-ca-lite` archives of `dist/`
  for the host into `bin/`, overwriting the files there.

## 1.20.1

fix: remove the CLAUDE.md content.

## 1.20.0

feat: a session of simple-ca takes options as NAME=VALUE, works in the directory of the CA of its context, and takes no --ca-dir.

- A line of a session is the group and its command, then options as `NAME=VALUE`, such as
  `days=30`, without white space around `=`, and the arguments, in any order. `"..."` holds `'`,
  `'...'` holds `"`, nothing is escaped, and a backslash is literal. `-NAME VALUE` is refused.
- The working directory of a session is the directory of the CA of the active context, so a
  relative path, such as the `CERT_PATH` of `cert pfx` and `cert revoke`, is a path in that CA.
- The commands of a session take no `ca-dir`; `context use DIR` works on the CA in `DIR`, in the
  hierarchy of its root CA, in place of `context use --ca-dir DIR`.
- `context set` and `context add` take `NAME=VALUE...`, several options at once, `context delete`
  takes `NAME...` for options and `NAME=VALUE...` for single values, and `context show` prints
  `NAME=VALUE`, quoted as a line takes it.
- `GROUP COMMAND help` prints the usage of a command, and in a session the usage texts show the
  options as `NAME=VALUE`.

## 1.19.12

gap: simple-ca-trust remove --fingerprint works on Windows and macOS too, and the usage of each command is its synopsis, a short description with its requirements, and its options.

- `simple-ca-trust remove --fingerprint SHA256` on Windows and macOS removes the CA it added with
  that fingerprint, as `list` writes it, from the stores or the keychain, and the trust of a root
  CA, without the CA's files, as on Linux.
- The usage of `simple-ca`, `simple-ca-lite`, `request-cert`, `token-setup`, `request-token`,
  `simple-ca-wif` and `simple-ca-trust` and of each of their commands is the synopsis, a
  description of one or two sentences, and the options. The description names what a command
  needs: the passphrase of an encrypted CA key, root, Administrator or the user's password for
  the trust stores, the IAM roles of the Google credentials, and
  `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` for an executable source. The details are in
  the guides.
- The guides state what only the usage texts said: the CA of `simple-ca-wif`, the checks and
  files of `google machine`, the leaf certificate of `cert pfx`, the order of `context list` and
  the values `context set` replaces, and the fingerprint of the index page for `--fingerprint`.

## 1.19.11

fix: simple-ca-trust remove --fingerprint removes a CA without its files on Linux.

- `simple-ca-trust remove --fingerprint SHA256` on Linux removes the CA with that fingerprint, as
  `list` writes it, from the trust store, when the CA's `ca_bundle.pem` is gone.

## 1.19.10

fix: release.mjs --push makes and pushes the tag vX.Y.Z alone.

- `./release.mjs --push` no longer makes the tag `src/vX.Y.Z` or pushes it beside `vX.Y.Z`.

## 1.19.9

fix: build.mjs is split into the modules of lib/.

- `build.mjs` parses the command line and runs the action from `lib/`: the options and helpers in
  `context.mjs` and `args.mjs`, the Go builds and tests in `go.mjs`, and `trust.mjs`, `deb.mjs`,
  `image.mjs`, `dist.mjs`, `builder.mjs` (`setup` and `apt`), `sums.mjs` and `assets.mjs` for
  the other actions; the commands and their output are as they were.
- The Development guide has a section for each action of `build.mjs`, and the other guides link
  to them; its examples of `sums`, `apt`, `docker` and `container` set their values in
  variables, and a section shows the commands that build the `simple-ca` and `simple-ca-full`
  images of an internal and of a public release.

## 1.19.8

fix: the Go module moves to src/, the build context of the images.

- The Go module is `src/`, `github.com/skoszewski/simple-ca/src`, with what the programs embed,
  the guides in `src/docs/`, the systemd units and the Debian package sources;
  `go install github.com/skoszewski/simple-ca/src@latest` installs `simple-ca`, and the commands
  of `src/cmd/` are installed by their paths below it.
- The images and the Debian packages build from `src/` with docker and the container CLI alike,
  without ignore files, and `build.mjs` copies no build context.
- `./release.mjs --push` also tags and pushes `src/vX.Y.Z`, the version of the Go module.
- The `simple-ca` package installs `systemd.md` as its documentation, in place of `README.md`.
- `./build.mjs setup` builds `simple-ca-builder`, the Ubuntu 26.04 image of the Linux
  tools of `build.mjs`, from `simple-ca-builder/`, which replaces `apt-repo/`.
- `./build.mjs apt` builds the repository in a container of `simple-ca-builder`, as the user
  running it, with the key and the passphrase file mounted read-only in `/run/secrets`, and fails
  while the image is missing.
- The usage text of `build.mjs` and `release.mjs` is short.

## 1.19.7

fix: the index page links to the webui pages only for a signed-in token.

- `GET /api/links` gives the links of the index page: those of the public pages without a token,
  and with a valid bearer token also "Tokens", "Certificates" and "Audit log", with the name of
  the token; a refused token counts as a refused credential.
- The index page draws its links from `/api/links`, and with `--webui` has a Login button that
  opens the login dialog of the pages, where it showed only who was signed in.
- The login dialog has the buttons "Login with token", "Sign in with LABEL" and Cancel, at the
  far right; Cancel closes it on the index page and returns to the index page from the others.
- On `/token-setup`, the buttons are "Get the token", "Sign in with LABEL" and Cancel, at the far
  right, as in the login dialog.
- The login dialog is wider and keeps its buttons in one row.
- Escape cancels `/token-setup` and `/token-describe`, as their Cancel or Close button does,
  unless a dialog or a chooser is open.

## 1.19.6

fix: serve takes the scheme from X-Forwarded-Proto of a trusted proxy.

- Behind a trusted proxy that terminates HTTPS, the index page, the ACME directory and the apt
  page give `https://` URLs, from the last value of the proxy's `X-Forwarded-Proto`, and the apt
  page no longer warns about plain HTTP. The header of any other peer is not read.

## 1.19.5

fix: the Docker guide prepares container CLI volumes and runs with --rm.

- The Docker guide gives a new volume of Apple's `container` CLI, which is owned by root, to the
  user 1000 of the image with `chown` of a busybox container, before `ca create` writes to it.
- Every `docker run` and `container run` example of the Docker guide removes its container when
  it stops, with `--rm`, also those that start `serve` with `-d`.

## 1.19.4

fix: simple-ca-full gets the archives and packages of every platform.

- `./build.mjs dist --all` writes the archives of every platform of the release workflow, `linux`,
  `darwin` and `windows` for `amd64` and `arm64`. Before the entry is tagged, it builds them: on
  macOS all of them, with the Go programs cross-compiled and each `simple-ca-trust` built by its
  own toolchain, after checking Swift and the .NET SDK; on another host, the `darwin`
  `simple-ca-trust`, and the `windows` one without the .NET SDK, are skipped with a note.
- The Debian packages of `dist --dpkg` built with Apple's `container` CLI are built for amd64 and
  arm64; with `docker`, they are still built for the architecture of the Docker engine.
- For a tagged entry, `dist --all` and `dist --dpkg` download the archives and the packages of
  its GitHub release instead of building them.

## 1.19.3

fix: the Docker guide runs the image under its registry name.

- The examples of the Docker guide that build and run `simple-ca` and `simple-ca-full` run the
  image by the name `build.mjs` gives it, below `SIMPLE_CA_REGISTRY` when it is set.

## 1.19.2

fix: the simple-ca-full guide shows a signing key with a passphrase.

- The simple-ca-full section of the Docker guide shows the repository signed with a gpg key
  without a passphrase and with one, `--passphrase-file`, in blocks of their own, beside the
  build of the packages and of the images.

## 1.19.1

fix: build.mjs apt and --full take only the files of the current version.

- `./build.mjs apt` builds the repository from the Debian packages of the newest `CHANGELOG.md`
  entry alone, `X.Y.Z-N` or `X.Y.Z~rc-N`, and leaves the packages of other versions in its
  source directory out.
- `./build.mjs docker|container --full` puts only the release archives of the newest entry into
  `simple-ca-full`, and leaves the archives of other versions out.

## 1.19.0

feat: serve offers checked downloads and an apt repository to clients.

- `serve --downloads DIR` lists at `/downloads/` the files of `DIR` whose `NAME.sha256`, as
  `sha256sum` writes it, holds their SHA-256, with their size and SHA-256, and serves them and
  their sum files; a file without a sum file, or with one that does not match, is not listed and
  not served. The SHA-256 links to the sum file, with a button copying it to the clipboard.
  The index page links to `/downloads/` in its header, and every page below the page.
- `serve --packages DIR` serves the apt repository in `DIR` as it is below `/apt/`, and at
  `/apt/` a page with the commands that set up the repository on a Debian or Ubuntu machine, for
  the address of the server, and its packages. The index page links to it as "Apt" beside
  "Downloads", and every page below the page.
- `./build.mjs docker|container --full [DL [APT]]` also builds `simple-ca-full`, `simple-ca` with
  the release archives of `DL`, `dist/` by default, and their sum files, and the apt repository
  `APT`, `apt/` by default; it runs `serve` with `--downloads` and `--packages` on them.
- `./build.mjs apt --key FILE [--passphrase-file FILE] [SOURCE [DEST]]` builds a flat apt
  repository of the `.deb` files of `SOURCE`, `dist/` by default, in a container build, signed
  with the gpg key of `FILE`, with its public key as `key.asc`, and writes it to `DEST`, `apt/` by
  default; a `DEST` that is not empty and holds no repository is refused.
- `./build.mjs sums DIR [GLOB]` writes `NAME.sha256`, the line of `sha256sum`, for each file of
  `DIR`, or each matching `GLOB`, whose sum file is missing or differs.
- `downloads` and `apt` cannot be issuing CA names.

## 1.18.2

fix: build.mjs container builds the image on the local Mac with Apple's container CLI, also for several platforms.

- `build.mjs container [--registry REGISTRY] [--push] [<os>/<arch>[,...]]` builds the image of
  the `Dockerfile` with the `container` CLI, tagged as `build.mjs docker` tags it, from a context
  of the files `.dockerignore` lists, and pushes both tags with `container image push` with
  `--push`.
- `build.mjs container` and `docker` take a comma-separated list of platforms, such as
  `linux/amd64,linux/arm64`, for a multi-platform image.

## 1.18.1

fix: the Docker builds of build.mjs are for the architecture of the Docker engine, and the image builds for another platform without emulation.

- `build.mjs deb`, `dist --dpkg` and `docker` without a platform build for the platform of the
  Docker engine, which may be a remote host of the docker context, instead of the architecture
  of the machine they are run on, which failed with "exec format error" on an engine of another
  architecture.
- The build stage of the `Dockerfile` runs on the platform of the engine and cross-compiles the
  programs, so `build.mjs docker` with a platform of another architecture needs no emulation.

## 1.18.0

feat: simple-ca-lite runs the certificate commands of simple-ca alone, with its own archive and Debian package, and the shared code is split into a Go package per domain.

- `simple-ca-lite` has the commands `ca create` and `show`; `cert create`, `sign`, `list`, `show`,
  `revoke` and `pfx`; `crl create`; `key encrypt` and `decrypt`. It has the same options and help
  as simple-ca, works on the same CA directory and writes the same audit records. It has no
  `serve`, tokens, docs or session.
- The release archives hold `simple-ca-lite-X.Y.Z-<goos>-<goarch>.tar.gz` (`.zip` for Windows),
  and the Debian package `simple-ca-lite` installs it to `/usr/bin`. `build.mjs build`, `dist`,
  `deb` and `dist --dpkg` build it as well.
- `build.mjs` writes the intermediate files of a build to `.build/`, which `clean` removes:
  the directories `dist` packs the archives from, the output of `dotnet publish` for Windows,
  the context of the `container` build and the download of the page assets. `bin/` holds the
  executables alone. The builds in Docker keep their temporary files in a tmpfs on `/tmp`, and
  the release workflow packs the archives in the temporary directory of its runner.
- The shared code is in `pkg/simpleca` and its subpackages: `jose`, `cert`, `tokens`, `acme`,
  `oidc` and `cli`. Each package has its own tests.
- Each request body of `serve` has the limit of its handler: 1 KiB for the setup-code exchange and
  `/api/federation-token`, 64 KiB for the others. A larger body is answered with status 413
  instead of being cut.
- The guide [Simple CA Lite](docs/simple-ca-lite.md) describes it.

## 1.17.4

fix: build.mjs dist writes the archive of the platform of the host alone.

- `build.mjs dist` builds the archive of the host's operating system and architecture only,
  instead of those of `linux`, `darwin` and `windows`; the release workflow builds the others.
- It refuses a host without the toolchain of its `simple-ca-trust`, `swift` on macOS and `dotnet`
  on Windows, instead of skipping the archive.

## 1.17.3

fix: build.mjs dist --dpkg with the container CLI writes the Debian package to dist/ instead of dist/out.tar/.

- With the `container` CLI, the package is taken from the `out.tar/<os>_<arch>/` directory that
  `container build` writes, and copied to `dist/simple-ca_<version>_<arch>.deb`.

## 1.17.2

fix: build.mjs dist --dpkg builds the Debian package with the container CLI of macOS.

- With the `container` CLI, the package is built from a context of the files that
  `debian-package/Dockerfile.dockerignore` lists, which `container build` sends without the error
  "changes out of order".

## 1.17.1

fix: the local builds of build.mjs are for the architecture of the host alone, also with a Docker engine of another one.

- `build.mjs dist` writes the archives of `linux`, `darwin` and `windows` for the architecture of
  the host alone, instead of for both `amd64` and `arm64`.
- `build.mjs dist --dpkg`, `deb` and `docker` without a platform give the container engine the
  platform `linux/<arch>` of the host, so a `docker` context on a host of another architecture no
  longer builds a package or an image of that one.

## 1.17.0

feat: simple-ca-wif sets up Google workload identity federation from the CA host, with the pool, the provider, the token type, and the token, access and federation.json of a machine.

- `simple-ca-wif google setup` creates the workload identity pool and the OIDC provider with the
  issuer and the keys of the CA, through the Google REST APIs. It sets `federation.issuer` and
  the token type in `simple-ca.json`. Run again, it leaves alone what exists and uploads the keys
  of the CA when they differ.
- `simple-ca-wif google machine NAME` gives the principal of the machine its roles, or creates a
  service account that the principal may impersonate. It then makes the token of the machine, or
  a one-time setup code, and writes `federation.json`.
- `simple-ca-wif` calls Google with `--access-token`, `GOOGLE_OAUTH_ACCESS_TOKEN` or Application
  Default Credentials. It is in the release archives, the Debian package and the image.
- The CA core is the Go package `pkg/simpleca`, and the client code of `request-cert`,
  `token-setup` and `request-token` is `pkg/client`.
- `request-cert` and `token-setup` exchange a setup code as `request-token` does, with the same
  error messages.
- The example pool ID of the guides is `lab-pool`, since Google requires 4 to 32 characters.
- `context delete` of the last values leaves no empty `context` section in `simple-ca.json`.
- `release.mjs --no-tag` makes an internal release: it commits the newest entry on `dev`, and with
  `--push` pushes `dev` alone, without a tag and without moving `main`.
- `build.mjs dist` writes the archives of the release workflow for an internal release to
  `dist/`, versioned with the newest entry, and with `--dpkg` its Debian package, built with the
  `container` CLI on macOS when it is installed, else with `docker buildx`.

## 1.16.1

fix: the prompt of the session edits the line in the width of the terminal instead of 80 columns.

- The prompt of `simple-ca` without arguments takes the width and height of the terminal each
  time it is shown, so a line wider than 80 columns no longer wraps at column 80. On Linux and
  macOS it also follows a resize of the terminal while a line is edited.

## 1.16.0

feat: simple-ca without arguments runs a session of commands, at a prompt with history and completion on a terminal or as a script from stdin, whose contexts switch the CA and keep option values for each CA in simple-ca.json.

- `simple-ca` without arguments runs the commands of a session in one process. On a terminal it
  reads them at a prompt with line editing, a history in `~/.simple-ca_history` (or
  `SIMPLE_CA_HISTORY`) and Tab completion; otherwise it runs the lines of stdin as a script,
  stopping at the first failing line with its exit status. A line is split as a shell splits it,
  and every command but `serve` is accepted. The passphrase of encrypted keys is asked once per
  session, and the commands of a script read no stdin.
- Each CA of the hierarchy is a context: a session started in a root CA directory works on the
  root CA, one started in an issuing CA directory on that issuing CA, and the prompt names it.
  The group `context`, known in a session alone, lists the CAs (`list`), switches the CA of the
  commands (`use`), and keeps option values for each CA (`set`, `add`, `delete`, `show`).
- The option values of a CA are kept in the new section `context` of `simple-ca.json`, `values`
  for the root CA and `cas` for each issuing CA. A command on that CA takes them for the options
  it is not given, in a session and on the command line alike; an option on the line wins.
- `release.mjs --push` takes the name of a git remote, any that `git remote` lists, or `all` for
  every remote, in place of the fixed `github`, `gitea` and `all`; a name that is not a remote is
  refused with the list of remotes.

## 1.15.3

fix: the Gitea workflow publishes the Debian package in the Debian registry of Gitea, in noble/main and resolute/main.

- The new step Publish package of `.gitea/workflows/build.yml` uploads `simple-ca_X.Y.Z-1_amd64.deb`
  to the Debian registry of the owner `CI_OWNER` at `CI_URL`, with the token `CI_TOKEN`, in the
  component `main` of the distributions `noble` and `resolute`, so apt installs it from
  `CI_URL/api/packages/CI_OWNER/debian`. A version already in a distribution is skipped.

## 1.15.2

fix: the Gitea workflow builds the Debian package for amd64 and attaches it to a Gitea release of the tag, and release.mjs --push publishes on GitHub, Gitea or both.

- `release.mjs --push` takes where to publish: `github`, the remote `origin`, `gitea`, the remote
  `gitea`, or `all`, both. It pushes `dev`, `main` and the tag in one atomic push to each remote
  that does not have the tag yet, and a tag made by an earlier `--push` is pushed as it is, so
  `--push gitea` can follow `--push github`. An entry is refused as published when its tag is on
  every remote named. A bare `--push` is refused with the usage.

- The new `.gitea/workflows/build.yml` runs for a pushed tag `vX.Y.Z` or `vX.Y.Z-PRE`, not for
  `vX.Y.Z-N`, on the Gitea copy of the repository. It checks the formatting and runs `go vet`,
  and refuses a tag that is not semver, not on `main`, or not the version of the newest
  `CHANGELOG.md` entry.
- It builds `simple-ca_X.Y.Z-1_amd64.deb` with `./build.mjs deb` and a `docker-container` builder
  of buildx, creates the Gitea release of the tag with the tag's message as notes, a prerelease
  for `-PRE`, and attaches the package.

## 1.15.1

fix: the release workflow builds the Debian package for amd64 and arm64 and adds both to the release.

- The new job `deb` of `.github/workflows/build.yml` runs `./build.mjs deb` on an amd64 runner
  and on an arm64 runner, `ubuntu-24.04-arm`, each with a `docker-container` builder of buildx,
  and the release holds `simple-ca_X.Y.Z-1_amd64.deb` and `simple-ca_X.Y.Z-1_arm64.deb` beside
  the archives.

## 1.15.0

feat: request-jwt becomes request-token, with a subcommand for each token, the access token of a Google service account and the credential file of Google's client libraries and gcloud, and the workload identity guides no longer repeat each other.

- `request-jwt` is renamed `request-token`, in `cmd/request-token/`, the release archives, the
  container image and the Debian package, and takes a subcommand: `api CODE` exchanges a setup
  code for the api token, `jwt` prints the JWT, `google-wif` the federated access token of Google,
  `google-access-token` the access token of a service account, and `entra-id` the access token of
  Entra ID. `--setup-code` is replaced by `api`, and the options of another cloud are no longer
  accepted; `federation.json` keeps its keys, and each subcommand reads those it uses.
- `request-token google-access-token` impersonates the service account of `service_account`,
  `SIMPLE_CA_SERVICE_ACCOUNT` or `--service-account` with the federated access token, with the
  scope of `google_scope`, `cloud-platform` by default.
- `request-token google-cred-config` writes `cred.json`, the credential file of
  `GOOGLE_APPLICATION_CREDENTIALS` and `gcloud auth login --cred-file`, for the provider and the
  service account. Its JWT comes from `request-token jwt --google-executable`, the answer of an
  executable source, or with `--credential-source file` from the file `request-token jwt --output`
  renews.
- [Workload identity federation](docs/workload-identity.md) links the two cloud guides at its
  start, and no longer has the sections Google Cloud and Microsoft Entra, whose commands repeated
  those of the cloud guides.
- [Google Cloud](docs/workload-identity/google.md) is rewritten in six steps with `request-token`.
  It describes the principal of a subject template, the mapping of a claim to an attribute and
  the limit of 8 uploaded keys. The new step 5 gives the roles to the principal of the machine,
  or to a service account it impersonates with `roles/iam.workloadIdentityUser`. Step 6 shows the
  one `federation.json`, exchanges a setup code with `request-token api` and gets both access
  tokens. The section Application Default Credentials and gcloud uses `google-cred-config`, with
  each credential source on its own. Appendix A shows the requests of `request-token` with curl
  and jq, and Appendix B a test call.
- [Microsoft Entra ID](docs/workload-identity/entra.md) links the static files of the general
  guide instead of repeating their commands, and says that Microsoft does not trust a certificate
  of the CA itself. Its step 5 uses `request-token api` and `request-token entra-id`, and an
  appendix shows their requests with curl and jq.
- The general guide says that `federation` is a section of `simple-ca.json` of the root CA, whose
  issuing CAs share its token types.

## 1.14.2

fix: a validity is given in minutes, hours, days, months or years, such as 30, 8h, 180d, 6m or 1y, and ./build.mjs deb builds a Debian package of simple-ca.

- Every duration, the `--valid` and `--otc-valid` options of the token commands, the Valid for
  fields of the token page, and `valid`, `max_valid` and `keep_expired` of `simple-ca.json` and
  `oidc-users.json`, is a whole number of minutes, or a whole number with one unit, `h`, `d`, `m`
  of 30 days or `y` of 365 days, with optional spaces before the unit. `m` is months, no longer
  minutes, and Go durations such as `1h30m` or `90s` are refused; a value in minutes is written
  without a unit, such as `15`.
- Durations are shown in the largest unit that holds them whole, such as `1y`, `2d`, `8h` or
  `15` for 15 minutes. The validity a pending token keeps for its setup code is stored the same
  way; one stored by an earlier release is still read.
- `./build.mjs deb` builds `dist/simple-ca_X.Y.Z-N_<arch>.deb` in Docker, for the architecture
  of the Docker host: `N` is 1 for an entry `X.Y.Z` and `N` for an entry `X.Y.Z-N`, with the
  programs of `vX.Y.Z`; it is `X.Y.Z~rc-N` while `vX.Y.Z` is not tagged. The build fails when
  the page's browser files cannot be downloaded.
- The package installs `simple-ca`, `request-cert`, `token-setup`, `request-jwt` and
  `simple-ca-trust` in `/usr/bin`, and `simple-ca.service`, `simple-ca-crl.service` and
  `simple-ca-crl.timer`, which are not enabled on install.
- It makes the system user `simple-ca` and `/etc/simple-ca`; purge removes the user and leaves
  the CA directory.

## 1.14.1

fix: the /help/ and /docs/ pages are drawn by serve-markdown 3.5.4, whose page bundles DOMPurify 3.4.17.

- serve-markdown 3.5.4 in place of 3.5.2; its page bundles DOMPurify 3.4.17, which fixes the
  advisories GHSA-cg2g-xh64-v4q7, GHSA-mrv2-3pqr-j5jr and GHSA-c6gr-qvv4-5v3f.
- `assets/markdown.sha256` holds the SHA-256 of its assets archive.

## 1.14.0

feat: the findings of a security review are fixed, with limits of the ACME server in simple-ca.json and simple-ca-trust add --fingerprint.

- The routes of an issuing CA, `/NAME/...`, take only a kebab-case `NAME`; a name with an escaped
  `/` or `..`, which reached a CA directory outside the root CA, is `404 Not Found`.
- A request whose subject holds a control character is refused by the signing API, the signing
  form, the certificate page and `cert sign`, and so is such a CN by `cert create`; a CN with a
  line end and tabs added forged lines to `index.txt`.
- The signing API and form refuse a subject with more than one CN, and a CN that is not a string.
- `/api/sign` refuses an `eku` or `ku` the certificate type does not have: a token adds no
  usages to its types.
- No certificate is issued valid past its CA: `cert create`, `cert sign`, the signing API, the
  certificate page, ACME and `ca create --issuing-ca` refuse it, naming the most days allowed. An
  issuing CA made without `--days` and `days.ca` is valid as long as its root CA.
- `index.txt` is changed under the lock file `index.txt.lock` and replaced at once, so `serve`,
  the certificate page and the commands do not lose each other's entries.
- `serve` has read, write and idle timeouts, and answers with `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY` and `Referrer-Policy: same-origin`; the token and certificate pages no
  longer answer an internal error with file paths.
- ACME: the new settings `acme.max_accounts` (1000), `max_orders` (50), `max_names` (100),
  `max_contacts` (10) and `max_nonces` (100000) limit what clients make the server keep; an
  account stores only its key, an RSA key of at most 8192 bits, and its contacts are checked when
  they change too.
- ACME: the http-01 check follows a redirect only to the same name on port 80 or 443, and a
  failed fetch or lookup no longer tells the client why; finalize refuses a request signed with
  the account key, and a certificate file that has a key beside it is not replaced.
- Refused credentials: an attempt is counted before it is checked, so requests sent together get
  no more guesses; a request without a credential counts as a refusal; a token `/token-describe`
  shows as expired, revoked, renewed or removed no longer forgets the refusals. The token,
  certificate and audit pages ask for the token before they call their API.
- OIDC: a discovery document whose endpoints are not `http` or `https` URLs is refused, and an
  unreachable provider no longer holds back the other requests of the sign-in.
- Private keys are written through a new file readable by the owner alone, so the wider mode of
  a file they replace is not kept; an encrypted key with more than 10000000 PBKDF2 iterations is
  refused.
- `simple-ca-trust add` prints the SHA-256 fingerprint of the root CA, and with the new option
  `--fingerprint` adds nothing unless the root CA has it, on Linux, Windows and macOS; the Linux
  version runs the command that rebuilds the trust store from the system directories, not from
  `PATH`.
- `request-cert`, `request-jwt`, `token-setup` and `examples/request-cert.mjs` make the key and
  token files they write as new files, wait at most 30 seconds for an answer, and the Go tools
  read at most 1 MiB of it.
- `build.mjs` checks the serve-markdown assets archive against the SHA-256 of
  `assets/markdown.sha256`.
- `go.mod` requires Go 1.27.3.

## 1.13.1

fix: cert list, cert show, ca show and the certificate page show whether the private key of a certificate or CA is encrypted.

- `cert list` has a `KEY` column: `ENC` for an encrypted key in the CA directory, `PLAIN` for an
  unencrypted one, `-` for none; the issuing CAs of a root CA show their `ca_key.pem`.
- `ca show` and `cert show` end with `Private key:`, `ENC`, `PLAIN` or `-`; `cert show` gives it
  for a file of one certificate named `NAME_cert.pem`.
- The certificate page has a Key column with a closed padlock for an encrypted key and an open one
  for an unencrypted key, and its Show dialog has the line Private key with the padlock.

## 1.13.0

feat: private keys are encrypted at rest with a passphrase, as PKCS#8 PBES2 files that OpenSSL reads, and the new commands key encrypt and key decrypt convert the keys of a CA.

- `SIMPLE_CA_KEY_PASSWORD`, or the file named by `SIMPLE_CA_KEY_PASSWORD_FILE`, is the passphrase
  of the private keys, one for every CA. A command that reads an encrypted key asks for it at its
  start when neither is set and the standard input is a terminal, and fails without it otherwise.
- With the passphrase known, `ca create`, `cert create` and the certificate page write the CA and
  certificate keys as `ENCRYPTED PRIVATE KEY` (PBKDF2-HMAC-SHA256, 600000 iterations,
  AES-256-CBC); without it they write unencrypted keys, as before.
- Every command and `serve` read encrypted keys, also those OpenSSL encrypts with PBES2, PBKDF2 and
  AES-CBC. `serve` gets the passphrase before it listens and does not start without it.
- `key encrypt` and `key decrypt` convert `ca_key.pem` and the `*_key.pem` files of the CA in
  `--ca-dir`, or with `--all` of the root CA and all its issuing CAs, and write the audit records
  `key.encrypt` and `key.decrypt`.
- The `--tls-key` of `serve` may be encrypted, and a key that does not match `--tls-cert` is
  refused at start.
- `golang.org/x/term` is a new dependency, for the prompt without echo.

## 1.12.5

fix: the menu of the guides groups the overview and the Google Cloud and Microsoft Entra ID walkthroughs of workload identity federation under one entry.

- The menu of `serve --docs` and of the repository's pages shows Workload identity federation as a
  group of Overview, Google Cloud and Microsoft Entra ID, in place of three entries of its own.

## 1.12.4

fix: the Google Cloud and Microsoft Entra ID walkthroughs of workload identity federation are guides in docs/workload-identity/, shown by serve --docs.

- The walkthroughs move from `examples/federation/` to `docs/workload-identity/google.md` and
  `docs/workload-identity/entra.md`. They are in the executable, and `serve --docs` lists them
  after Workload identity federation, which links them.
- `.serveignore` hides `examples/` again, and `bin/` in place of `build/`.

## 1.12.3

fix: examples/federation/entra.md sets up Microsoft Entra ID workload identity federation for one machine, as google.md does for Google Cloud, which request-jwt serves without the Node.js script.

- `examples/federation/entra.md` walks through the issuer published for Entra ID, the
  application with its federated credential and roles, the token of the machine, and the access
  token of `request-jwt` or curl; the guide and the menu of the pages link it.
- `examples/federation/google-access-token.mjs` is removed, as `request-jwt` does what it did;
  `google.md` no longer names it.

## 1.12.2

fix: ./build.mjs docker takes its registry from SIMPLE_CA_REGISTRY when --registry is not given.

- `./build.mjs docker` puts the image below the registry of `SIMPLE_CA_REGISTRY` when it is set
  and `--registry` is not given; `--registry` replaces it.

## 1.12.1

gap: tokens-db.json holds api tokens alone, a token with the new scope federate gets unstored JWTs from /api/federation-token, which request-jwt exchanges for Google and Entra ID access tokens, and a CA with an EC P-256 key signs ES256.

- `request-jwt`, a new Go command in `cmd/request-jwt/` beside `request-cert` and `token-setup`,
  in the release archives and the container image, gets a JWT from `/api/federation-token` with
  an api token with the scope `federate`, and prints it, or with `provider` the Google access
  token of its exchange at Security Token Service, or with `tenant_id` and `client_id` an Entra ID
  access token of the client credentials flow. Its settings `ca_url`, `token`, `token_file`,
  `provider`, `tenant_id`, `client_id` and `scope` come from `federation.json`, or the file of
  `--config`, replaced by `SIMPLE_CA_*` environment variables, replaced by options.

- A JWT of a token type, such as `google` or `azure`, is no longer a token of `tokens-db.json`.
  It is issued when asked for, recorded as `token.issue` in the audit log, and never stored; it
  has no `scope`, and simple-ca refuses a JWT with an issuer or an audience.
- The scope `federate` and `token create --federate-type TYPE`, with `--audience` and `--claim`,
  make an api token that gets new JWTs of that type at `POST /api/federation-token`, or
  `/NAME/api/federation-token` of an issuing CA, with an empty body: the token decides the JWT.
  The JWT is valid for the new `valid` of the type, `1h` by default, never after the token
  expires. A token with the scope `federate` and no token type gets no JWTs, and grants the scope
  on the token page, also a token of an OIDC profile with `federate`.
- `token issue --token-type TYPE NAME` prints one unstored JWT on the CA host.
- The issuer and the token types are the new `federation` section of `simple-ca.json`,
  `federation.issuer` and `federation.types`, in place of `tokens.issuer` and `token_types`, which
  are refused.
- `token create --token-type`, `tokens.token_type` of `simple-ca.json`, the `api` token type, the
  `simple_ca_token` claim and the `token_type` of the OIDC profiles are gone. Entries of 1.12.0
  with a token type load without it.
- `token list` and the token page show the token type of a token with the scope `federate` as
  Federates, and the token page creates such tokens and filters by them. On the token page, the
  token type opens a dialog of the token type, the audience and the claims, and a type based on a
  built-in type shows it, as `gcp-wif (google)`. The name of a token opens a dialog of the token
  as JSON. Its create dialog shows the name, the
  validity, the scopes and the clients first, then the Signing and Federation groups only for
  the scopes chosen, hidden otherwise.
- The list of a chooser in a dialog of the pages is no longer cut off by the edge of the dialog:
  it opens below the chooser, or above it where there is more room, and closes when the dialog
  scrolls.
- `token describe` and the signed-in dialog of the pages show the certificates of a token with
  the scope `sign` alone, and `token list` and the token page show `-` in place of the count for
  the others.
- The index page has no Sign a request button; its Sign Form Link column gives the URL of the
  signing form of each CA whose key is on the server, with a button copying it to the clipboard.
- The guide [Workload identity federation](docs/workload-identity.md) describes the scope
  `federate`, and the discovery document and the key set published as static files for Microsoft
  Entra ID, which has no upload of keys, and `examples/federation/google.md` sets up Google Cloud for one machine, step by step.
- `ca create --key-type ec` gives a CA an ECDSA P-256 key, `rsa` (RSA 4096) by default, chosen
  for each CA. Its certificates and CRLs are signed `ecdsa-with-SHA256`, and its tokens and the
  JWTs of its token types ES256; `token jwks` and `jwks.json` give its EC key, and the discovery
  document names ES256. The `ca.create` audit record names the `key_type`.
- `cert create --key-type rsa|ec` makes the key of the certificate, of the type of the CA key by
  default. A certificate of an EC key, also of a request signed by `cert sign`, the signing API,
  the signing form or ACME, has no `keyEncipherment` key usage.

## 1.12.0

feat: token types give a token the JWT that Google and Microsoft Entra workload identity federation exchange, with the JWKS from token jwks and serve.

- `token create --token-type` picks the token type: `api`, the default, `google`, with the
  audience given by `--audience` and a validity of at most 24 hours, or `azure`, with the audience
  `api://AzureADTokenExchange`. `token_types` of `simple-ca.json` redefines them or adds types,
  with an audience, a subject template of `{name}` and `{ca}`, a longest validity and claims.
- `--audience` replaces the audience of the type, and `--claim NAME=VALUE` adds claims to the JWT.
- A token with an audience carries the issuer `tokens.issuer` of `simple-ca.json`, or
  `ca_publish_base_url`, followed by `/NAME` for an issuing CA. `tokens.token_type` sets the
  default type, also for the profiles of the OIDC sign-in.
- Every JWT names the CA key in its header with `kid`, the RFC 7638 thumbprint. A JWT whose
  subject is not the token name carries the name in `simple_ca_token`, and simple-ca accepts it.
- `token jwks` prints the JSON Web Key Set of a CA, for `gcloud ... --jwk-json-path`. `serve`
  publishes `/.well-known/openid-configuration` and `/jwks.json` of the root CA, and of each
  issuing CA below `/NAME/`, when the CA has an issuer.
- `token create --cert-type` replaces `--type`, which stays accepted. `token list` heads the
  certificate types of a token `CERT TYPES`, and `token describe`, the token page and its
  signed-in dialog label them `Cert types`.
- `token list`, `token describe`, the token page and its signed-in dialog show the token type,
  issuer, audience, subject and claims; the token page creates typed tokens and filters by token type. The
  `token.create` and `token.renew` audit records name the token type and audience.
- The new guide [Workload identity federation](docs/workload-identity.md) sets up Google Cloud
  and Microsoft Entra.
- `./build.mjs` writes the executables to `bin/` in place of `build/`, and `clean` removes
  `bin/`.

## 1.11.5

fix: the certificate page offers a PKCS#12 file with a random password to download, also after Create a certificate.

- A certificate whose key is in the CA directory has a Download button, left of Revoke. It makes
  the PKCS#12 file of the certificate, as `cert pfx` does, with a new random password; a dialog
  shows the password once and offers the file, which the server does not keep.
- Create a certificate ends with the same dialog for the new certificate and its key.
- `POST /certificates/api/certs/pfx` returns the file and the password, `GET .../api/certs` tells
  with `has_key` which certificates have a key, and `POST .../api/certs` returns the `serial`.

## 1.11.4

fix: the signing forms and the setup and describe pages have a Cancel button in place of their links.

- Cancel returns to the page of `serve` the page was opened from, also after a refused request
  or an OIDC sign-in, or to the index page; it does not use the history of the browser.
- The links "All CAs", "Set up a token" and "Describe a token" are no longer on the signing forms,
  also not on a form of a CA that signs no requests; "All CAs" and "Set up a token" are no longer
  on the setup and describe pages. The setup page has Close in place of Cancel once the token is
  shown.
- The Show button of a certificate on the certificate page stands at the right of its row, after
  Revoke, so it keeps its place whether the certificate can be revoked or not.
- An error on the token, certificate and audit pages goes away with the next request that
  succeeds, such as showing another certificate; it stayed until the page was loaded again. A
  message such as "CRL written." stays.
- The token, certificate and audit pages no longer link to themselves at the top; each links to
  the other two.
- With `--webui`, the index page shows "Signed in as NAME" with Sign out when the tab keeps the
  token of a page, as the token, certificate and audit pages do; a token refused as invalid is
  forgotten.

## 1.11.3

fix: the audit page shows the time, event, CA, actor, way and client at first, and the lists of the pickers are as wide as their widest choice.

- The audit page starts with the columns Time, Event, CA, Actor, Via and Client; the Columns picker
  shows the columns of the other keys of the records. The columns shown are kept in the address as
  `?columns=` while they differ from these, in place of the hidden ones as `?hide=`.
- An open picker list was as wide as its button, so with a scrollbar that takes width, such as
  that of the Columns picker of the audit page, its longer choices were cut, as "Setup ...". The
  list now grows to its widest choice, within the window, and keeps room for the scrollbar.
- The Info dialog of a CA on the index page no longer has a "Sign a request" button; the row of
  the CA keeps it.

## 1.11.2

fix: the Columns picker of the audit page reads All, Some or None, in place of the names of every column shown.

- The collapsed Columns picker named every column shown, which made it as wide as the page; it
  now reads All, Some or None.

## 1.11.1

gap: the audit page has a Columns picker that hides and shows its columns, headed in words.

- The Columns picker of the audit page chooses the columns shown, several at a time; the hidden
  ones are kept in the address as `?hide=`.
- The columns of the keys of the records are headed by their words, such as Setup Code and OIDC
  User, in place of `setup_code` and `oidc_user`.

## 1.11.0

feat: the APIs match the commands, a page describes a token, and a release has one archive per platform.

- **Breaking:** `/api/sign` needs `type`, `name` and `days`, and takes `ku` and `eku`, as
  `cert sign` takes `--type`, the request file name, `--days`, `--ku` and `--eku`.
  `request-cert` gets `--days` and `--name`, and it and the example clients send `server` and 365
  days by default, as `cert sign` defaults them, and the CN as the name.
- **Breaking:** the APIs of the token and certificate pages take no defaults: a token create needs
  `valid`, `scopes` and, for the scope `sign`, `types`; a renew needs `valid`. A field a request
  does not use is refused. The pages fill in the defaults of the commands.
- **Breaking:** `tokens.localhost` of `simple-ca.json` is gone; `--localhost` and the box of the
  token page are never a default. A profile of `oidc-users.json` still sets `localhost`.
- The renew question of the token page has "Valid for", filled with the validity `token renew`
  keeps.
- A certificate signed at `/api/sign`, on the signing form or by an ACME client is written as
  `NAME_cert.pem` beside `index.txt`, without a key, which stays with the client. The Show button
  of the certificate page failed for these with "no certificate file of the CA directory holds
  the certificate". Certificates signed before this release have no file, and cannot be shown.
- `cert sign`, the sign of the certificate page, the signing API and ACME replace the file of an
  earlier certificate of the name, which `index.txt` still lists, and refuse the name `ca`, whose
  file is the CA certificate.
- `cert create` of a certificate whose cert and key exist fails, with the message the API answers
  with `409`; `cert revoke` of a revoked certificate fails, with the message of the API.
- The errors of the APIs name the value, not a command option, such as `the validity in days must
  be a positive integer` in place of `--days must be a positive integer`.
- A token of another CA of the server is refused with an error naming both CAs, in place of
  `invalid token`.
- A request without a token to the signing API, the signing form, the pages or the new page is
  recorded as `auth.refused` in the audit log.
- The new page `/token-describe`, "Describe a token", shows the attributes of a token pasted into
  it, as `token describe` does, with its CA; the pages link it beside "Set up a token".
- `GET /NAME/api/sign` answers `405 Method Not Allowed` with `Allow: POST`, as `GET /api/sign`
  does.
- `examples/token_setup.py` leaves out a path of the URL, as `token-setup` does.
- `./build.mjs` writes the executables to `build/`, and `clean` removes `build/` in place of the
  files of the root directory, so it no longer removes `simple-ca-mini.py`.
- A release has one archive for each platform, `simple-ca-X.Y.Z-<goos>-<goarch>`, holding
  `simple-ca`, `request-cert`, `token-setup` and `simple-ca-trust`, in place of the separate
  `simple-ca-trust` archives of macOS and Windows; the Linux version of `simple-ca-trust`, which
  had no release archive, is now in the Linux archives.

## 1.10.3

fix: the audit page shows the audit log of the server, with the records of all its CAs in one list, in place of those of one CA chosen.

- The audit page has no CA selector. Its list has a CA column and a CA filter, so a refused request
  to any CA shows with the rest; an issuing CA token still sees the records of its own CA alone.
- `GET /audit/api/entries` takes no `ca` and answers with the records the token sees.

## 1.10.2

fix: request-cert and the example clients take the URL of the CA, and add /api/sign themselves.

- `request-cert`, `examples/request_cert.py`, `examples/request-cert.mjs` and
  `examples/request-cert.sh` take `CA_URL`, such as `https://pki.example.com` for the root CA or
  `https://pki.example.com/servers` for the issuing CA `servers`, in place of the URL of its API,
  which gave `405 Method Not Allowed`. A URL ending in `/api/sign` still works.

## 1.10.1

fix: the container image builds again, with token-setup in its build context.

- `.dockerignore` lets `cmd/token-setup` into the build of the `Dockerfile`, which failed with
  `"/cmd/token-setup": not found`.

## 1.10.0

feat: the new command token-setup exchanges a setup code for its token, beside request-cert in the release archives and the container image.

- `token-setup [--url URL] [--token-file NEW_FILE] CODE` prints the token, or writes it to the new
  file, mode 0600. The server is `--url` or `SIMPLE_CA_URL`, and a path of the URL is left out, so
  the URL of an issuing CA works too; the file is also `SIMPLE_CA_TOKEN_FILE`.
- An answer without a token is reported with its status and text, also a page of a proxy in front
  of `serve`.

## 1.9.8

fix: a token whose setup code has expired can be renewed, the new example token_setup.py exchanges a setup code for its token, and the examples exchanging one with curl print the answer of a refused exchange, in place of a jq error or the word null as the token.

- `token renew` and the Renew button of the token page take a token whose setup code has expired,
  with a new code or a JWT; the token keeps the validity it was to have from the old code. A code
  that has not expired is still revoked first.
- `examples/token_setup.py` exchanges a setup code and prints the token.
- The examples of `/help/` and `docs/signing-api.md` keep the answer of the server and read the
  token from it. An answer without a token, an error or a page of a proxy, is printed; `token.txt`
  is not left behind, and `TOKEN` stays empty.

## 1.9.7

fix: "Documentation" moves below the pages of serve, beside "Signing help", the version and the theme button, and both links open in a new tab.

- With `serve --docs`, "Documentation" shows below the index page, the token, certificate and
  audit pages, the signing forms and `/token-setup`, in place of the link at the top of the index
  page.
- "Signing help" and "Documentation" open in a new browser tab, which leaves the page they are on
  as it is.

## 1.9.6

fix: the pages of serve --docs show the title of the guide in the browser tab, in place of its file name.

- Each guide in `docs/` has its title in its front matter, as `help/index.md` has, in place of its
  first heading. The page shows the title in its top row.

## 1.9.5

fix: "Signing help" moves below the pages of serve, beside the version and the theme button, and "Set up a token" is also on the token, certificate and audit pages and the signing forms.

- "Signing help" shows below the index page, the token, certificate and audit pages, the signing
  forms and `/token-setup`, in place of the links at the top of the index page and "How to sign"
  on the signing forms.
- The token, certificate and audit pages and the signing forms link to "Set up a token".

## 1.9.4

fix: the audit page shows each key of the records in a column of its own, in place of a single Details column.

- The table has a column for each key of the records shown, so the columns follow the search and
  the filters; a record without a key shows `-` in its column.

## 1.9.3

fix: the Details column of the audit page lists the keys of a record with their values, a pair on each line, in place of the raw key=value text.

- Each key of a record that has no column of its own shows on a line with its value, and a record
  without such keys shows `-`.

## 1.9.2

fix: the pages of serve keep a token refused for the scope of a page, which still opens the other pages of the browser tab.

- A token without the scope of the token, certificate or audit page, or not allowed from the
  client, no longer signs the tab out: the page asks for another token, and the pages the token
  opens still open with it. An invalid token is forgotten.
- A token from a setup code or an OIDC sign-in without the scope of the page is kept in the same
  way.

## 1.9.1

fix: the tests are split from main_test.go into a test file beside each source file they test, and the tests of the audit log and of theme.json no longer print the output of the commands and the errors they cause on purpose.

- The tests of `main_test.go` are in a test file for each source file they test, such as
  `ca_test.go`, `api_test.go` and `audit_test.go`; `main_test.go` keeps `TestMain`, the shared
  helpers and the tests of the command line.
- The audit test drops what the commands it runs print, such as `Token deploy revoked`.
- The `theme.json` test silences the errors it causes with a broken and an invalid file.

## 1.9.0

feat: the commands and serve write an audit log of every change to a CA and every credential handed out or refused, which serve also sends to the systemd journal or its standard error, audit list reads, and the audit page of serve --webui shows; serve logs everything in the format of the audit records, and logs requests only with --request-log.

- Each record is a line of `key=value` pairs, written by Go's `log/slog`, with the time first.
  The record names the event, the CA, the way the change was made (`via`), the actor and, for
  `serve`, the client.
  - The events are `ca.create`, `cert.issue`, `cert.revoke`, `cert.pfx` and `crl.write`;
    `token.create`, `token.renew`, `token.revoke`, `token.purge`, `token.setup` and
    `token.oidc`; and `auth.refused` and `auth.held`.
  - A record holds no token, setup code, ID token, key or password.
- The records of the root CA and its issuing CAs go to `audit.log` in the root CA directory,
  mode 0600, which `audit.file` of `simple-ca.json` moves. The file is opened for each record,
  so `logrotate` can rename it; a record that cannot be written is reported on the standard error.
- `serve` also sends each record to the systemd journal when it runs under systemd, each key a
  field such as `SIMPLE_CA_EVENT`, and to the standard error otherwise, where container runtimes
  collect it. The journal is used on Linux alone.
- `audit list` prints the records, filtered by `--event`, `--ca`, `--actor`, `--since` and
  `--until`.
- The new token scope `audit` opens the audit page of `serve --webui` at `/audit/`. It shows the
  newest records of a CA with a search and filters of the event and the way, from
  `GET /audit/api/entries`. `audit` cannot be the name of an issuing CA.
- The new guide `docs/audit.md` describes the records, the outputs, `audit list` and the page.
- `serve` logs its start, its pages, warnings and errors as records of the same format, such as
  `event=serve.start` and `event=serve.error`, in place of free-text lines, and no longer adds
  a line of its own beside the audit record of a change. In the journal, errors and warnings
  have their priority.
- `serve` logs each request, as `event=http.request` with the method, path, status and client,
  only with `--request-log` or `serve.request_log` of `simple-ca.json`; it is off by default.
- The certificate page no longer makes `serve` print the output of the commands, such as the
  fields of a new certificate, and signs a request without a temporary file.
- `docs/configuration.md` lists `oidc.reuse_token`, and the colours of `/oidc-callback` and the
  audit page in its table of `theme.json`.
- The form creating a token on the token page chooses the scopes and the certificate types in
  multi-select dropdowns in place of rows of check boxes; `*` chosen stands alone.
- `systemd/simple-ca.service` allows Unix sockets, so `serve` reaches the systemd journal.
- `simple-ca-mini.py` is in the repository again, unchanged at version 1.3.0, with its guide
  and its systemd unit.
- The guides are corrected against the code, among them:
  - `token renew` refuses a token waiting for its setup code, and `token list` and
    `token describe` show the OIDC user;
  - a client is held back from its 6th refused credential;
  - the names `tokens`, `certificates` and `audit` are refused as issuing CA names;
  - a CA without its key on the server can still revoke its certificates on the certificate page;
  - the `--days` defaults of `simple-ca.json`;
  - the audit page, its scope and `audit.log` in the guides of the pages, systemd and Docker;
  - the status codes of the APIs, and the clients `X-Forwarded-For` names;
  - the macOS behaviour and version of `simple-ca-trust`, and what `build.mjs clean` and
    `release.mjs` do.

## 1.8.5

fix: Enter in a field of a question of the token and certificate pages answers it with its action, in place of Cancel.

- Enter in "Code valid for" or "Code usable from" of the renew question, or in "Validity in
  days" of the question writing the CRL, closed the question as Cancel did. It now renews the
  token or writes the CRL; Cancel still closes it without doing so.

## 1.8.4

fix: the dialogs of the pages of serve no longer close on a click beside them, which a text selection dragged out of a field was taken for.

- Selecting the text of a field with the mouse, such as "Code valid for" of the form creating a
  token, closed the dialog when the pointer was released beyond its edge. The dialogs of the
  index page and of the token and certificate pages now close only with their Close or Cancel
  button, or with Escape.

## 1.8.3

fix: the theme CSS is written without a temporary string, and a test decodes the signed certificate without one.

- The CSS of the colours of `theme.json` writes each selector straight into its buffer, as it
  writes each colour; the CSS is unchanged.
- The cross-CA token test reads the certificate the signing API answers with by `fmt.Append`.

## 1.8.2

gap: serve holds back a client whose tokens, setup codes or ID tokens are refused repeatedly, the Status and Scope filters of the token and certificate lists take several values, and the labels of the pages are short.

- `serve` counts the credentials it refuses with `401 Unauthorized` for each client, an IPv6
  client by its /64. This covers the signing API, the signing forms, `/api/token-setup`,
  `/token-setup`, `/api/oidc-token` and the API of the token and certificate pages.
  - After 5 refusals in a row, the client is held back for 1 second, doubling with each further
    refusal up to 15 minutes.
  - While held back, it gets `429 Too Many Requests` with `Retry-After`, without its credential
    being checked.
  - An accepted credential, or an hour without a refusal, forgets the refusals.
- The labels and notes of the pages are short, without explanations, such as "One-time setup
  code" for "One-time setup code: hand out a code, exchanged once for the token". This covers:
  - the token and certificate forms and the renew dialog;
  - the scopes and the certificate types;
  - the sign-in dialog, the signing forms, `/token-setup`, the CA bundle of the index page;
  - the notes about a CA whose key is not on the server.
- The certificate form has no line of the name rules below the subject. "Valid for, in days" is
  "Validity in days".
- The renew dialog and the form creating a token show "Code valid for" and "Code usable from"
  only while "One-time setup code" is checked, so a renewal or a token without a setup code shows
  no code fields.
- The attributes of a token made by the OIDC sign-in, in "Your token" of the token and
  certificate pages and in `token describe`, show the OIDC user and the OIDC issuer as two
  values, in place of "USER of ISSUER". "Your token" is as wide as the dialog showing a token
  once, so an issuer URL fits on one line.
- The "Sign in with" button of the signing forms is beside "Sign and download", in place of
  below the token field.
- Status, of both lists, and Scope, of the token list, take one value or more, ticked in their
  picker, which stays open while they are ticked. Status shows the items of any status ticked,
  and Scope the tokens having every scope ticked. The address keeps the values separated by
  commas, such as `?status=expired,revoked`.
- A filter picker, such as Made by of the token list, showed a long choice, "OIDC sign-in",
  cut short in its list. It is now as wide as its longest choice. On a screen too narrow for
  that, it is as wide as the line.
- The examples of the guides fit in 100 columns:
  - the JSON examples of the guides and the JSON files of `examples/oidc/` have one key per
    line, and one item per line in an array of more than one;
  - long shell commands are continued on the next line.
- The end of `docs/docker.md` is a paragraph again, no longer shown as code.

## 1.8.1

gap: the token and certificate lists have a search and filters, and an OIDC sign-in asks before it replaces the active token of its user, which with oidc.reuse_token it can take again instead.

- The token list has a search over the name, OIDC user, status, scopes, types, domains, IP
  addresses, clients and certificate serials of a token. Its filters pick the status (active,
  waiting for a setup code, expired or revoked), a scope, and whether the OIDC sign-in made the
  token.
- The certificate list has a search over the subject, serial number, status and revocation
  reason, and a filter of the status: valid, expired or revoked.
- A search shows the items holding every word of it, in any letter case, with a count of those
  shown. The search and the filters are kept in the address of the page, so a reload or a link
  keeps them.
- The links between the token and the certificate page keep the CA shown, in place of opening
  the other page at the root CA.

- A sign-in with an active token stops on `/oidc-callback`. It names the token, with its issue
  time and expiry, and offers Replace it or Cancel. Replacing the token stops it working in
  scripts and other browsers. An expired or revoked token is replaced without asking.
- `POST /api/oidc-token` then answers `409 Conflict` with `active`, the CA, name, issue time and
  expiry of the token. It makes nothing and leaves the ID token unused, so the same ID token is
  sent again with `"replace": true`.
- With `"reuse_token": true` in the `oidc` section of `simple-ca.json`, the question also offers
  Use the current token. That answers with the active token unchanged, for `"reuse": true`.
  `GET /api/oidc` reports `reuse_token`.

## 1.8.0

feat: serve hands out tokens to the users of an OIDC provider, generic, Keycloak or Entra ID, who sign in on the token and certificate pages, the signing forms and /token-setup and get the token profile oidc-users.json gives their user, group or role.

- The `oidc` section of `simple-ca.json` sets up the sign-in: `provider` (`generic`, `keycloak`
  or `entra`), `issuer`, `client_id`, `scopes`, `label`, and the `user_claim`, `groups_claim`
  and `roles_claim` of the ID token, whose defaults come from the provider.
- The pages sign in as a public client with the authorization code flow and PKCE. The redirect
  URI is `/oidc-callback` of `serve`, which redeems the code in the browser.
- `POST /api/oidc-token` exchanges the ID token for the token of its user, checked against the
  JWKS of the provider. `GET /api/oidc` answers with the settings of the sign-in.
- `oidc-users.json` in the root CA directory holds the token profiles, each with its CA and the
  settings of the `tokens` section, and the rules giving them to users and groups. The first
  matching rule wins; without one, a role named like a profile gives that profile.
- A token made by the sign-in is named after its user, such as `alice-example-com`, and is made
  anew on each sign-in. `token list`, `token describe` and the token page show its OIDC user, and
  renewing it keeps the user.
- The sign-in dialog of the token and certificate pages, the signing forms and `/token-setup`
  have a "Sign in with" button when the sign-in is set up. The token fills the token field of a
  signing form, and `/token-setup` shows it once.
- `serve` refuses to start with OIDC settings or an `oidc-users.json` it cannot use.
- The new guide `docs/oidc.md` covers setting up a generic provider, Keycloak and Entra ID, and
  `examples/oidc/` holds examples for each.

## 1.7.2

fix: the pages of serve widen with the screen beyond the width of a tablet.

- The index page and the token and certificate pages take 11/12 of a screen from 1280 pixels
  wide and 5/6 from 1536 pixels, up to 2560 pixels, in place of at most 1024 pixels.
- The signing forms and `/token-setup` take 3/4 of a screen from 1280 pixels wide and 2/3 from
  1536 pixels, up to 1920 pixels, in place of at most 768 pixels.

## 1.7.1

gap: the API of the token and certificate pages answers with structured data alone, which the pages lay out, the sign-in dialog has no theme button, and serve refuses an empty --address.

- `GET /certificates/api/certs/show` answers with `certificate`, the content of the certificate
  as fields, such as `not_after`, `key` and `ip_addresses`, in place of `fields`, the lines of
  `cert show` as label and text pairs. Its subject and issuer are type and value pairs, and its
  key IDs and fingerprint hex without colons.
- `GET /tokens/api/cas` and `GET /certificates/api/cas` answer with `user_token`, the signed-in
  token as a token of `GET /tokens/api/tokens`, in place of `user_attributes`, label and text
  pairs. A token of `GET /tokens/api/tokens` has `issued`, `certs` lists the serials of its
  certificates in place of their count, and `ips` and `clients` are the prefixes as stored.
- A CA of `/api/cas` has `id`, `subject`, the type and value pairs of its subject, `has_key`, and
  `theme`, the colours of its `theme.json`, in place of the CSS; `role`, `label` and `name` are
  gone. A certificate of `GET /certificates/api/certs` has `subject` as type and value pairs, in
  place of `name`, the one-line `subject` and `subject_attributes`.
- The theme button is below the token and certificate pages alone, not in their sign-in dialog.
- `serve --address ""` is a usage error, "--address must not be empty; 0.0.0.0 is all
  interfaces", before `serve` looks for the CA.

## 1.7.0

feat: token create --otc and token renew --otc hand out a one-time setup code, exchanged once at /api/token-setup or on the sign-in of the token and certificate pages for the token.

- `token create --otc` prints a one-time setup code, such as `K7QF-M2XA-JP4D-W5ZR`, instead of
  the token, which waits for it with no JWT. `--otc-valid` sets how long the code can be
  exchanged, 15 minutes by default, and `--otc-network` the clients it is exchanged from. Only
  the SHA-256 of the code is kept in `tokens-db.json`.
- `serve` exchanges a code once at `POST /api/token-setup` for the token, valid for its
  `--valid` from then on, and its scopes; an unknown, used or expired code is `401`, a client outside
  `--otc-network` `403`.
- The sign-in of the token and certificate pages takes a token or a setup code; a code is
  exchanged, and the token it gives is shown once, signing in once its dialog is closed. A token
  without the scope of the page is shown once too, saying so, and the page then asks for another.
  The sign-in dialog links to the index page, All CAs, to leave without signing in.
- The token page creates a token with a setup code and shows the code once; a token waiting for
  its code is marked `setup code`, and is revoked, which cancels the code, but not renewed.
- `token renew --otc`, with `--otc-valid` and `--otc-network`, and the renew question of the token
  page renew a token with a setup code in place of its JWT: the old JWT stops working at once,
  and the new one is made when the code is exchanged.
- `token list` shows `setup until TIME` or `setup expired` for a token waiting for its code;
  `token renew` refuses it, and `token revoke` cancels its code.
- The page `/token-setup`, "Set up a token" on the index page, exchanges a setup code in a
  browser and shows the token once, with a Copy button and the attributes of the token.
- `token describe NAME` prints the attributes of a token of the CA: its status, issue time,
  scopes, types, domains, IP addresses, clients, setup code and certificates.
  `token describe --token-file FILE` or `--stdin` describes a token itself from its JWT, and with
  `--ca-dir` also checks its signature and reads the rest from the `tokens-db.json` of that CA.
- "Signed in as NAME" on the token and certificate pages opens a dialog of the attributes of the
  signed-in token, as `token describe` prints them.
- Every page of `serve` has a theme button below it, and in the sign-in dialog of the token and
  certificate pages, an icon of a screen, a sun or a moon, which goes through system, light and
  dark; the browser keeps the choice for all the pages.
- `theme.json` in a CA directory, of the root CA or of an issuing CA, sets colours of the pages of
  `serve` about that CA, by role, such as `head` and `action`, for the light and the dark theme,
  so the pages of one CA are told apart from those of another; a CA without it keeps the built-in
  colours. The index page and `/token-setup` take those of the root CA, a signing form those of
  its CA, and the token and certificate pages those of the CA chosen. `serve` refuses to start
  with an unknown role or a value that is not a colour. The guide of the configuration lists the
  roles in a table, with their built-in light and dark colours and those of an example, as hex
  values. `examples/themes/` holds five themes, ember, forest, violet, crimson and ocean, each a
  `theme.json`.
- `demo_ca.png`, at the top of the README, shows the index page of `serve --webui` with its links,
  version and theme button.
- The signing form takes a setup code in place of a token: the code signs that one certificate,
  with the limits of its token, which is revoked once the certificate is issued, so it never
  leaves `serve`; a refused request leaves the code usable. `/api/sign` takes tokens only.
- `request-cert` and the clients of `examples/` take a setup code with `--setup-code CODE`: they
  exchange it at `/api/token-setup` of the server of `API_URL`, request the certificate with the
  token, and write the token to `--token-file` or `SIMPLE_CA_TOKEN_FILE`, a new file, when it is
  given, for later requests.
- The help of `serve` at `/help/` shows how to exchange a setup code with `curl`, the page or
  `request-cert`, and how to sign one certificate with a code on the form.
- Every page of `serve`, the index page, the signing form and the token and certificate pages,
  shows the version of `simple-ca` below its content, and `serve` prints it at start,
  `simple-ca v1.7.0 serving the CAs of DIR`, followed by the URL of each page on a line of its
  own: `Index page:`, and with `--webui` `Token page:` and `Certificate page:`.
- `./build.mjs build` and `./build.mjs trust` build the Go programs of a newest `CHANGELOG.md`
  entry that is not tagged yet as its release candidate, such as `v1.7.0-rc`, in place of the
  version Go derives from git.

## 1.6.1

fix: the token and certificate pages link to the index page and to each other, simple-ca.service runs serve with --webui, and the guides show the pages over HTTP, with HTTPS as an option.

- The token and certificate pages link to the index page, All CAs, and to each other, as the
  index page links to them.
- `systemd/simple-ca.service` runs `serve --webui`, so the token and certificate pages are on
  port 8080 of the host.
- `docs/systemd.md` shows the first token, with the scopes `tokens` and `certs`, and, for HTTPS,
  the certificate of the host and a drop-in naming it in `SIMPLE_CA_TLS_CERT` and
  `SIMPLE_CA_TLS_KEY`.
- `docs/serve.md` and `docs/signing-api.md` describe plain HTTP as the normal case of the pages,
  and HTTPS with `--tls-cert` and `--tls-key` as an option where the network is not trusted.
- `examples/compose.yaml` runs `serve --webui` with Docker Compose, the CA directory in a named
  volume; `docs/docker.md` shows how to create the CAs and the first token with it.
- `kubernetes/kubernetes.yaml` runs `serve --webui` in Kubernetes on a persistent volume claim,
  with an init container of the image `kubernetes/Dockerfile` builds, which creates the CAs the
  claim lacks; `docs/docker.md` describes them, and making a token with `kubectl exec`.

## 1.6.0

feat: serve --webui serves the token and certificate pages, which replace token webui and cert webui, tokens have the scopes sign, tokens and certs, and SIMPLE_CA_TLS_CERT and SIMPLE_CA_TLS_KEY name the HTTPS files.

- `token webui` and `cert webui` are removed. `serve --webui` serves the token page at
  `/tokens/` and the certificate page at `/certificates/`, with their APIs below `api/` of each,
  and the index page links to them. Over plain HTTP beyond the loopback address, `serve` warns
  that their tokens can be read on the network. `tokens` and `certificates` cannot be issuing CA
  names.
- `token create --scope SCOPE`, which may be specified multiple times, `sign` by default or
  `tokens.scopes` of `simple-ca.json`, gives a token its scopes: `sign` for the signing API and
  the signing form, `tokens` for the token page and `certs` for the certificate page. `--type`,
  `--domain`, `--ip` and `--localhost` belong to `sign` and are refused without it. A token in
  `tokens-db.json` without scopes has the scope `sign`.
- `--scope *` gives a token every scope, and `--type *` lets it sign every certificate type of
  `simple-ca.json`, also one added later, `server` by default; `*` is given alone. The token page
  has a `*` box for each, and a token with the scope `*` can give every scope.
- The pages ask for a token with their scope instead of a key printed at the start, show whose
  it is and sign out. A root CA token opens every CA, an issuing CA token only its own CA. A
  token is accepted from the clients it allows, behind the trusted proxies of `serve`. Changes
  are logged with the token's name.
- The token page creates tokens with `sign` and the scopes of its own token, and renews, revokes
  and removes only the tokens whose scopes it has; it has a Scopes column and scope checkboxes.
- `/api/sign` and the signing form refuse a token without `sign` with `403 Forbidden`.
- `token list` has a SCOPES column.
- `serve` takes the certificate and the key of HTTPS from `SIMPLE_CA_TLS_CERT` and
  `SIMPLE_CA_TLS_KEY` without `--tls-cert` and `--tls-key`.
- The help of the commands, the labels, questions and messages of the web pages, and the guides
  of the signing API are worded more plainly.
- The certificate page shows each certificate by the CN of its subject, with a popup of the
  subject attributes, and a token of an issuing CA opens the page on its own CA.

## 1.5.14

gap: token webui and cert webui serve their pages over HTTPS with --tls-cert and --tls-key.

- `token webui` and `cert webui` take `--tls-cert` and `--tls-key`, as `serve` does, and serve
  the page and its API over HTTPS with them, without the warning about plain HTTP; the two are
  given together.

## 1.5.13

fix: the ACME guide shows how to get, renew and revoke a certificate of serve with lego, and systemd units renew it daily.

- `docs/acme.md` goes step by step through getting a certificate of an issuing CA with lego 5:
  the CAs and `acme.domains`, `serve` over HTTPS with a certificate of a CA the clients trust or
  of its own CA, whose root CA certificate lego is given with `LEGO_CA_CERTIFICATES`, the
  `http-01` and `dns-01` challenges, the files lego writes, renewal, and revocation with the CRL
  that publishes it.
- `examples/simple-ca-lego.sh` gets or renews the certificate of its host with lego, from the
  settings of the environment, and `systemd/simple-ca-lego.service` and
  `systemd/simple-ca-lego.timer` run it daily, with the settings of `/etc/simple-ca-lego.env`;
  `docs/acme.md` describes their installation.

## 1.5.12

fix: token webui and cert webui show a CA by the CN of its subject, with a popup of its attributes, and the token page shows no stray null.

- The pages of `token webui` and `cert webui` show a CA by the CN of its subject, or the whole
  subject without one, whose popup lists the attributes of the subject, as the index page of
  `serve` does; `/api/cas` gives each CA its `name` and `subject_attributes`.
- The token page of a CA without tokens no longer shows the word `null` above its Create button.

## 1.5.11

fix: the container image runs as the user and group 1000, the first user of Ubuntu, and /data belongs to them.

- The image runs as uid and gid 1000, on `gcr.io/distroless/static-debian13`, instead of
  `nonroot`, 65532, of its `:nonroot` tag, and its `/data` belongs to 1000:1000, so a host
  directory of the first user of an Ubuntu host is writable at `/data` without `--user`.

## 1.5.10

fix: the /help/ and /docs/ pages of serve are drawn by serve-markdown 3.5.2, which fixes a rendering bug.

- `serve` draws its `/help/` and `/docs/` pages with the `render` package and the browser files
  of serve-markdown 3.5.2, in place of 3.5.0, which fixes a bug in their rendering.

## 1.5.9-2

update: the README shows the index page of simple-ca serve, and a documentation or packaging release is pushed to main without a tag, which nothing builds.

- `README.md` opens with `demo_ca.png`, the index page of `serve` for a root CA and one
  subordinate CA.
- `./release.mjs --push` of a version `X.Y.Z-N`, a later release of the same code with changes to
  the documentation or the packaging alone, moves `main` to `dev` and pushes them without a tag,
  so nothing is built; the entry goes into the notes of the next tagged release. The release
  workflow also skips such a tag made by hand; a prerelease such as `vX.Y.Z-rc.1` is still built.

## 1.5.9

fix: build.mjs docker pushes the image it builds with --push.

- `./build.mjs docker` runs `docker buildx build` without `--load`, and `--push` pushes
  `simple-ca:X.Y.Z` and `simple-ca:latest`, below the registry `--registry` names.

## 1.5.8

fix: build.mjs docker builds the image of simple-ca as simple-ca:X.Y.Z and simple-ca:latest, below the registry --registry names.

- `./build.mjs docker [--registry REGISTRY] [<goos>/<goarch>]` builds the `Dockerfile` with
  `docker buildx build`, tagged with the version of the newest `CHANGELOG.md` entry and `latest`,
  below `REGISTRY` when it is given, with that version as `VERSION`, and loads the image into the
  local images.

## 1.5.7

fix: the index page of serve lists the CAs, with the details of each in a dialog opened by its Info button.

- The index page lists the CAs with their name, the CN of the subject, or the whole subject
  without one, whose popup lists the attributes of the subject, their role, Root CA or
  Subordinate CA, in place of root CA or issuing CA and its name, and expiry, an Info button and,
  for a CA that signs requests, a link to its signing form; the Info button opens a dialog of the
  details and the files of the CA, as the cert webui shows a certificate, and `/#NAME`, where
  `/NAME` redirects, opens the dialog of the issuing CA `NAME`.

## 1.5.6

fix: the /help/ page of serve shows how to request a certificate with request-cert first, and the signing form chooses the certificate type with the dropdown of the web pages.

- `/help/` shows `request-cert` first: where to get it, the command, the files it writes and its
  options; the commands of `openssl`, `curl` and `jq` follow, for certificates with IP addresses
  or a request made elsewhere.
- The signing form of `serve` chooses the certificate type with the dropdown of `token webui` and
  `cert webui`, in place of the browser's own; `serve` serves its scripts below `/assets/webui/`.
  Each type is shown with what its certificates are for, such as `server: TLS server and TLS
  client` or `none: no key usages`, and the empty choice reads "Default: the token's first type".
- A request of a type the token does not allow is refused with the types the token allows, and
  the advice to choose one of them or the default, its first type.

## 1.5.5

fix: the releases carry request-cert beside simple-ca, and simple-ca-trust for macOS and Windows.

- The release archives `simple-ca-X.Y.Z-<goos>-<goarch>` hold `request-cert`, the Go client of
  the signing API, beside `simple-ca`, with the release as its version.
- The release workflow builds `simple-ca-trust` for macOS, amd64 and arm64, with Swift on
  GitHub's Xcode 27 image, and for Windows, amd64 and arm64, with .NET, and publishes them as
  `simple-ca-trust-X.Y.Z-darwin-<arch>.tar.gz` and `simple-ca-trust-X.Y.Z-windows-<arch>.zip`;
  each prints the release as its version. The Windows one runs on the installed .NET 10 runtime.
- `./build.mjs trust` gives the Windows `simple-ca-trust.exe` the version in the
  `InformationalVersion` environment variable, else `dev`.

## 1.5.4

gap: simple-ca-trust add and remove take the root CA certificate or a CA bundle with --file, instead of --ca-dir.

- `simple-ca-trust add --file FILE` and `remove --file FILE` take the root CA certificate or a CA
  bundle, PEM or DER, under any name, instead of `ca_bundle.pem` of the CA in `--ca-dir`; the
  two options cannot be given together.

## 1.5.3

fix: build.mjs trust writes the project file of the Windows simple-ca-trust, which builds again, running on the installed .NET runtime or self-contained with --self-contained.

- `./build.mjs trust` writes `trust/windows/simple-ca-trust.csproj`, which is not in the
  repository, before building the Windows `simple-ca-trust.exe`, which failed with MSB1003
  without it.
- `./build.mjs trust --self-contained` builds a Windows `simple-ca-trust.exe` carrying the .NET
  runtime; without it, the executable runs on the .NET 10 runtime installed on the machine.

## 1.5.2

fix: the Windows simple-ca-trust builds with the .NET SDK alone, on any host, and runs on the installed .NET runtime.

- The Windows `simple-ca-trust.exe` is published as a single file running on the .NET 10 runtime
  installed on the machine, instead of a native executable whose build needs Visual Studio's C++
  tools; `dotnet publish --self-contained` makes one carrying the runtime.
- `./build.mjs trust windows/<goarch>` builds it on any host with the .NET 10 SDK.

## 1.5.1

fix: simple-ca builds without a Go workspace, go.sum holding the checksums of serve-markdown's render package.

- `go.sum` holds the checksums of `github.com/skoszewski/serve-markdown/v3` v3.5.0 and of
  `go.yaml.in/yaml/v3`, which the release workflow, `go install` and the `Dockerfile` need; the
  release workflow of 1.5.0 failed at `go vet` for their lack, and published nothing.

## 1.5.0

feature: serve shows the clients of the signing API how to request a certificate at /help/, and serve --docs the guides at /docs/, drawn by serve-markdown's render package; token webui and cert webui manage the tokens and the certificates on web pages, and token renew renews a revoked or expired token, which is kept until purged; simple-ca-trust adds the CAs to the trust store of Windows, macOS or Linux.

- `serve` shows `help/index.md`, embedded in the executable, as a page at `/help/`: what a client
  needs, and how to make a key and a request with `openssl`, send it with `curl` and `jq`, save
  and check the certificate, what the errors mean, and the signing form. `/help` redirects to
  `/help/`. The index page links to it as "Signing help", and the signing forms as "How to sign".
- `serve --docs` shows the guides of `docs/`, embedded in the executable, at `/docs/`, with a menu
  of the guides in the order of the README; `/docs/` opens `usage.md`, and the index page links to
  it as "Documentation". An executable built without the page's browser files refuses `--docs`.
- The page needs the browser files of serve-markdown's page: `./build.mjs assets` downloads them
  from the serve-markdown release `go.mod` names into `assets/markdown/`, `build`, `test` and
  `check` do so when they are missing, and the release workflow and the `Dockerfile` embed them.
  An executable built without them, as `go install` builds it, has no `/help/` page.
- `ca create --issuing-ca help` and `--issuing-ca docs` are refused, being the routes of the pages.
- `token webui` serves a web page managing the tokens of the root CA and its issuing CAs, one CA
  at a time, chosen in a selector: it lists them, creates a token in a dialog with the options of
  `token create` and the defaults of `simple-ca.json`, and renews, revokes and removes tokens. It
  listens on `127.0.0.1:8081` by default. It prints the URL of the page with a random key as its
  `?key=` query, valid until it stops. The page draws everything from the JSON API of
  `token webui` below `/api/`, which takes the key in `Authorization: Bearer KEY` and refuses any
  request without it; the page reads the key from the URL, or asks for it. A new or renewed
  token is shown once, in a dialog with a Copy button, and leaves the page when the dialog
  closes; renewing a token still accepted, revoking and removing ask in a dialog.
- `cert webui` serves a web page managing the certificates of the root CA and its issuing CAs,
  one CA at a time, as `token webui` does the tokens, on `127.0.0.1:8082` by default: it lists
  the certificates and the CRL of a CA, shows the fields of a certificate as `cert show` does,
  creates a certificate and signs a request in a dialog with the options of `cert create` and
  `cert sign`, revokes a certificate for a reason, and writes the CRL. It writes the files to the CA directory as the commands do, and offers none to download.
- `token revoke` keeps the token in `tokens-db.json` without its JWT ID, expired at once, instead
  of removing it; an entry without a JWT ID is a revoked token. Its JWT is refused as revoked,
  and `token list` and the page show `revoked` in place of the expiry. The name stays taken until
  the token is purged.
- `token renew NAME` renews a token, revoked, expired or not: it gets a new JWT ID and is valid
  from now, for `--valid`, else as long as it was before or, revoked, for the default validity of
  `token create`, with what it allowed; the JWT it had is refused from then on.
- A revoked or expired token stays in `tokens-db.json`, to be renewed, until `token purge` removes
  it for good: `token purge` removes every revoked and expired token, and `token purge NAME` one of
  them; `serve` no longer removes expired tokens on its own. With `tokens.keep_expired` in
  `simple-ca.json`, such as `720h`, `serve` removes the tokens expired, or revoked, for longer than
  that, on start and every 5 minutes.
- `token list` and `token webui` show a single IP address of a token as the address, such as
  `127.0.0.1`, rather than as the prefix `127.0.0.1/32`; `tokens-db.json` keeps the prefix.
- The index page and the signing forms follow the light or dark theme of the browser, as the
  `/help/` and `/docs/` pages do.
- `simple-ca-trust add` adds the root CA of the CA in `--ca-dir`, read from `ca_bundle.pem` of
  the root CA, to the trusted roots and its issuing CAs to the intermediate CAs of the user, or
  of the machine with `--machine`; `remove` removes them and `list` lists them. It is written for each platform with
  its own toolset: .NET in `trust/windows/`, Swift in `trust/macos/` and Go in
  `cmd/simple-ca-trust/` for Linux, which adds the CAs as trust anchors. `./build.mjs` builds the
  Linux version with the rest, and `./build.mjs trust [<goos>/<goarch>]` the version of the host,
  or of the platform named, skipping one the host's toolchains cannot build; the releases do not
  carry it yet.
- `serve`, `token webui` and `cert webui` run the same HTTP server: each logs every request to
  the standard error, including those of unknown paths, which `serve` did not log, and an empty
  `--address` is an error of all three.
- The request field of the signing form, like the text fields of `token webui` and `cert webui`,
  is not autocorrected, capitalized or spell-checked by the browser.
- `./build.mjs` on Windows writes `simple-ca.exe`, which Windows runs, in place of `simple-ca`.
- The Go client of the signing API moves from `examples/request-cert/` to `cmd/request-cert/`, a
  command of the module: `go run ./cmd/request-cert` runs it, and
  `go install github.com/skoszewski/simple-ca/cmd/request-cert@latest` installs it.
- `request-cert` takes options: `--token-file`, `--type` and `--out-dir`, each replacing its
  environment variable, `--version`, and `-h` for the usage; wrong arguments print the usage and
  exit with 2. The token is read only from `SIMPLE_CA_TOKEN` or the token file, never from the
  command line.
- `./build.mjs build` also builds `request-cert`, named as `simple-ca` is: `request-cert`,
  `request-cert.exe` on Windows, or `request-cert-<goos>-<goarch>`; `clean` removes it.
- The Docker image holds `request-cert` in `/usr/local/bin`, beside `simple-ca`; it runs with
  `--entrypoint request-cert`.

## 1.4.0

feature: signing API tokens allow any name, IP addresses and localhost, are limited to client addresses behind trusted proxies, and take defaults from simple-ca.json; issuing CA, type and token names are kebab-case, and ca create takes --ca-url.

- `token create --domain '*'` makes a token that allows any DNS name, and any email domain for
  user types.
- `token create --ip` allows IP address SANs, and a CN that is an IP address, for the server name
  rules: an address, such as `192.0.2.10`, a prefix, such as `10.0.0.0/8`, or `*` for any
  address, repeated for more.
- `token create --localhost` allows `localhost` certificates, with the IP SAN `127.0.0.1`. A
  token takes at least one `--domain`, `--ip` or `--localhost`.
- `token create --host ADDRESS` and `--network PREFIXES`, a comma-separated list, limit the
  client addresses a token is accepted from; a request from another address is
  `403 Forbidden`. `--host 192.168.1.4 --domain '*'` signs any name for 192.168.1.4 alone.
- `serve --trusted-proxy`, or `serve.trusted_proxies` of `simple-ca.json`, names the proxies
  whose `X-Forwarded-For` header gives the client of the signing API: the last address in it that
  is not a trusted proxy. The header of any other peer is not read.
- `tokens` of `simple-ca.json` holds the defaults of `token create`, `valid`, `types`, `domains`,
  `ips`, `localhost`, `hosts` and `networks`, each replaced by the option of the same name.
- `tokens-db.json` keeps the prefixes of a token in `ips` and `clients`, and `token list` shows
  them in the `IPS` and `CLIENTS` columns; the `STATUS` column is gone, and an expired token not
  purged yet is marked `(expired)` after its expiry time.
- The names of issuing CAs (`ca create --issuing-ca`, also in `simple-ca-mini.py`), of the
  certificate types of `simple-ca.json` and of tokens are kebab-case: words of lower-case letters
  and digits joined by hyphens, such as `lab-servers`, `web-server` and `web-deploy`; other names
  are refused.
- `ca create --ca-url URL`, in `simple-ca` and `simple-ca-mini.py`, sets the base URL of the AIA
  and CRL Distribution Point extensions; its former name, `--ca-publish-base-url`, is still
  accepted and no longer listed in the help.

## 1.3.0

update: simple-ca and simple-ca-mini group their commands under ca, cert, crl and token, a Dockerfile builds an image of simple-ca, and the documentation is in docs/.

- The commands of `simple-ca` are `simple-ca GROUP COMMAND`, and the old names are refused:
  `make-ca` is `ca create`, `info` is `ca show` for a CA and `cert show FILE` for a file,
  `make-cert` is `cert create`, `sign` is `cert sign`, `make-pfx` is `cert pfx`, `revoke-cert`
  is `cert revoke`, `list` is `cert list`, `make-crl` is `crl create`, and `make-token`,
  `list-tokens`, `revoke-token` and `purge-tokens` are `token create`, `token list`,
  `token revoke` and `token purge`; `serve` stays.
- `simple-ca GROUP` and `simple-ca GROUP -h` list the commands of a group.
- `simple-ca-mini.py` has `ca create`, `cert create`, `cert pfx` and `serve`, in place of
  `make-ca`, `make-cert` and `make-pfx`.
- `systemd/simple-ca-crl.service` runs `simple-ca crl create --all`; an installed copy of the
  unit is replaced with this one.
- `Dockerfile` builds an image of `simple-ca` on distroless, run as a non-root user, with the CA
  directory `/data` on a volume; it runs `serve` on port 8080 by default.
- The README holds the overview, installation and a quick start; the guides are in `docs/`:
  `usage.md`, `directory-layout.md`, `configuration.md`, `serve.md`, `acme.md`,
  `signing-api.md`, `examples.md` (the former `examples/README.md`), `systemd.md`, `docker.md`,
  `simple-ca-mini.md` and `development.md`.

## 1.2.0

feature: serve signs certificate signing requests at /api/sign and on the /sign page for JWT tokens made with make-token.

- `serve` signs a CSR sent as JSON in a `POST` to `/api/sign` (root CA) or `/NAME/api/sign`
  (issuing CA `NAME`), authenticated by a bearer token of that CA, and returns the certificate
  and its chain as JSON; the certificate is recorded in `index.txt`.
- A token allows certificate types and domains: the CN, DNS names and email domains of the
  request must be a domain of the token or below one; other subject attributes and other SANs
  are refused.
- `make-token` creates a token, a JWT signed with the CA key, valid for `--valid`, one hour by
  default, and records it in `tokens-db.json` of the CA directory; `list-tokens` lists the tokens
  and `revoke-token` revokes one by removing it from `tokens-db.json`.
- `purge-tokens` removes the expired tokens from `tokens-db.json`; `serve` removes those of all
  its CAs when it starts and every 5 minutes.
- The commands and `serve` change `tokens-db.json` under the lock file `tokens-db.json.lock`.
- `/sign` and `/NAME/sign` are a form that takes a pasted CSR, a certificate type and a token,
  and downloads the signed certificate as `NAME_cert.pem`; for a CA without tokens or without
  its key, the page says so in place of the form.
- The index page shows the signing API URL of each CA with tokens, and links to its form.
- `examples/` holds clients of the signing API in Python, Node.js, Go and the shell, which make
  an EC P-256 key and a request and write the key, the certificate and its chain; they read the
  token from `SIMPLE_CA_TOKEN` or from the file `SIMPLE_CA_TOKEN_FILE` names.
- `/NAME` and `/NAME/` of an issuing CA redirect to its section of the index page, `/#NAME`,
  instead of `404 Not Found`.

## 1.1.0

feature: simple-ca-mini.py, a Python 3 version of simple-ca driving the openssl command.

- `simple-ca-mini.py` creates root and issuing CAs (`make-ca`), server, user and none
  certificates (`make-cert`) and PKCS#12 bundles (`make-pfx`) in the directory layout of
  `simple-ca`, using the Python standard library and `openssl`.
- `simple-ca-mini.py serve` serves the CA certificates, as PEM and DER, and the CA bundle over
  HTTP, with an index page of the CAs.
- `systemd/simple-ca-mini.service` runs `simple-ca-mini serve` for a CA in `/etc/simple-ca`.
- `docs/simple-ca-mini.md` describes Simple CA Mini, and the README points to it.

## 1.0.3

fix: make-cert and sign write safe certificate file names, and release.mjs publishes with --push only.

- `make-cert` names the files of a user certificate after its whole CN, and replaces each run of
  characters other than letters, digits, `-` and `_` with one `_`: `Alice Example` is written as
  `Alice_Example_cert.pem`; a CN that gives no file name, such as `...`, is refused.
- `sign` names the certificate after the request file by the same rule: `my web.v2.csr` is
  written as `my_web_v2_cert.pem`; a request file that gives no name, such as `+.csr`, is refused.
- `release.mjs` only commits the newest entry, with its summary line as the message, which marks
  the entry as released; the next change needs a new entry.
- `release.mjs --push` tags `dev`, moves `main` and pushes `dev`, `main` and the tag; the release
  notes are the entries since the last tagged one. `--no-push` and `-m` are gone.

## 1.0.2

fix: the releases have no Debian packages, and the release workflow runs no tests.

- The Debian packages are dropped: the releases hold the executables alone, and
  `./build.mjs package` is gone.
- The release workflow checks the formatting and runs `go vet`, without running the tests.

## 1.0.1

fix: release.mjs no longer runs the build and the tests.

- `release.mjs` commits, tags and pushes without running `build.mjs check`; the release workflow
  checks the sources.

## 1.0.0

feature: initial release

- `make-ca` creates a root CA or an issuing CA, each with an empty first CRL; `--write-conf`
  writes an `openssl ca` configuration.
- `make-cert` issues server, user and none certificates, with hostname, IP, email and numeric
  OID SANs; `--ku` and `--eku` add key usages and extended key usages to those of the type.
- `sign` signs a CSR, copying only its subject and SANs, after confirmation or with `--force`.
- `make-pfx` writes a PKCS#12 bundle encrypted with AES-256.
- `revoke-cert` and `make-crl` revoke certificates, with an optional `--reason`, and write CRLs
  with the reason codes; `make-crl --all` writes the CRLs of a root CA and all its issuing CAs.
- `info` shows a CA or the certificates of a file, and `list` the certificates a CA issued.
- `serve` serves the CA certificates, CRLs and the CA bundle, as PEM and P7B, over HTTP or HTTPS,
  with an index page of the CAs.
- `serve` is an ACME server for each CA, with the http-01 and dns-01 challenges, for the names
  under `acme.domains` of `simple-ca.json`.
- `simple-ca.json` holds the publish base URL for AIA and CRL Distribution Point extensions,
  default validity periods, and certificate types.
- The certificates are recorded in an OpenSSL-compatible `index.txt`, shared with `openssl ca`.
- systemd units for `serve` and for a daily `make-crl` of every CA in `/etc/simple-ca`.
- Release builds for Linux, macOS and Windows on amd64 and arm64, and Debian packages for amd64
  and arm64.
