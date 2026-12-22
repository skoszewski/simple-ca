---
title: Docker
---

The `src/Dockerfile` builds an image of `simple-ca`: the static executable on
`gcr.io/distroless/static-debian13`, run as the user and group 1000, the first user of Ubuntu, with
`request-cert`, the Go [client of the signing API](examples.md), `token-setup`, which exchanges
a setup code for its token, `request-token`, which gets the JWTs of workload identity
federation and the access tokens of the clouds, and `simple-ca-wif`, which sets up Google
workload identity federation, beside it. The CA
directory is `/data`, a volume, and `SIMPLE_CA_DIR` points at it, so every command works with the
CA there. Without arguments the container runs `serve` on all interfaces, port 8080; with
arguments it runs them as a command.

`./build.py docker build` compiles the programs with the Go of the host, to `.build/linux-<arch>/`,
and packs them into the image with `docker buildx build`; nothing is compiled in a container. The
image is `simple-ca:X.Y.Z`, the version of the newest `CHANGELOG.md` entry, and `simple-ca:latest`,
and its programs report `vX.Y.Z`, also for an entry `X.Y.Z-N`, whose image is `simple-ca:X.Y.Z-N`;
`--registry REGISTRY`, or else `SIMPLE_CA_REGISTRY` when it is set, puts both below the registry,
as `REGISTRY/simple-ca:X.Y.Z`; a repeated `--registry`, or white-space separated registries in `SIMPLE_CA_REGISTRY`, tag the
image, both versions, below each of them. The image is for `linux/amd64` and `linux/arm64`, whichever
the engine is, and a platform such as `linux/arm64` builds for it alone.
The image build only copies files, so a platform of another architecture needs no emulation on the
engine. The image is loaded into the local image
store, and `docker push` below puts it in a registry.

The label `org.opencontainers.image.version` of the image holds its version, `X.Y.Z` or `X.Y.Z-N` as
in its tag, and `org.opencontainers.image.title` its name, `simple-ca`, so that `latest` tells which
version it is, in a registry without pulling it, and in the image store of Docker or of Apple
`container`:

```sh
IMAGE=registry.example.com/simple-ca:latest

docker buildx imagetools inspect "$IMAGE" --format '{{json .Image}}' \
  | grep '"org.opencontainers.image.version"'
docker image inspect "$IMAGE" \
  --format '{{index .Config.Labels "org.opencontainers.image.version"}}'
container image inspect "$IMAGE" \
  | jq -r '.[].variants[].config.config.Labels["org.opencontainers.image.version"]'
```

The first and the last print a line for each platform of the image.

`./build.py docker prune` removes from the image store of the Docker engine, which may be a remote
host of the docker context, every tag of `simple-ca` whose image is not the one tagged `latest`;
`--image NAME` names another image, and `--registry REGISTRY`, or else `SIMPLE_CA_REGISTRY`, the
registries below which the tags are looked for, each in turn. `--dry-run` only lists them. The registry keeps them.

The image is one image index with an image of each platform. `./build.py docker build` takes a
platform, or a comma-separated list of them, to build for in place of both, and the variable
`SIMPLE_CA_BUILD_NATIVE_ONLY`, set to any value, limits it to the platform of the engine:

```sh
./build.py docker build
./build.py docker build linux/amd64
```

A multi-platform image needs a host that supports it: a buildx builder of multi-platform builds, and
an image store that holds them, such as the containerd image store. On an engine without them, name
one platform.

`./build.py quick` builds the same image, and compiles `simple-ca-lite` and `simple-ca-trust`, which
are not in the image, to `.build/linux-<arch>/` too.

`./build.py docker push` pushes a built image without building it, so one build goes to several
registries:

```sh
./build.py docker build
./build.py docker push --registry registry.example.com
./build.py docker push --registry example
```

It takes `simple-ca:X.Y.Z` as `./build.py docker build` names it without `--registry`, below
`SIMPLE_CA_REGISTRY` when that is set, the first of them when there are several, and fails when
the local image store lacks it. It tags it as `REGISTRY/simple-ca:X.Y.Z` and
`REGISTRY/simple-ca:latest` and pushes both, for each `REGISTRY` of `--registry`, else
`SIMPLE_CA_REGISTRY`, such as a host name or a Docker Hub user.

With `--apple`, `docker build`, `docker push` and `docker prune` use Apple
[`container`](https://github.com/apple/container) and its image store on a Mac in place of Docker.
Its builder has to be running (`container builder start`) for `docker build`.

```sh
IMAGE=${SIMPLE_CA_REGISTRY:+$SIMPLE_CA_REGISTRY/}simple-ca

./build.py docker build
docker volume create simple-ca
docker run --rm -v simple-ca:/data "$IMAGE" ca create \
  --ca-url http://pki.example.com:8080 "My Root CA"
docker run --rm -v simple-ca:/data "$IMAGE" ca create --issuing-ca servers "My Servers CA"
docker run -d --rm --name simple-ca -p 8080:8080 -v simple-ca:/data "$IMAGE"
docker exec simple-ca simple-ca cert list --ca-dir /data/servers
```

`IMAGE` is the name of the image `./build.py docker build` builds, below `SIMPLE_CA_REGISTRY` when
it
is set; the later examples call it `simple-ca`.

A new named volume is writable by the user 1000. A host directory mounted at `/data` must be
writable by uid 1000, as a directory of the first user of an Ubuntu host is, or the container is
run with `--user` of the owner of the directory. `serve` writes `acme.json`, `tokens-db.json`,
`audit.log` and the files of the certificates it issues, such as `certificates-db.json`, to the CA
directories, so `/data` is mounted read-write. With
`--tls-cert` and `--tls-key`, the certificate and the key are files of the volume or of another
mount:

```sh
docker run -d --rm -p 8443:8443 -v simple-ca:/data simple-ca serve --address 0.0.0.0 --port 8443 \
  --tls-cert /data/servers/pki_cert.pem --tls-key /data/servers/pki_key.pem
```

`SIMPLE_CA_TLS_CERT` and `SIMPLE_CA_TLS_KEY` name them in the environment instead:

```sh
docker run -d --rm -p 8443:8443 -v simple-ca:/data \
  -e SIMPLE_CA_TLS_CERT=/data/servers/pki_cert.pem -e SIMPLE_CA_TLS_KEY=/data/servers/pki_key.pem \
  simple-ca serve --address 0.0.0.0 --port 8443
```

The password of an encrypted key is `SIMPLE_CA_TLS_KEY_PASSWORD_FILE`, or `SIMPLE_CA_TLS_KEY_PASSWORD`,
which is not that of the CA keys.

`request-cert` runs with `--entrypoint`. It writes the key, the certificate and the chain to its
working directory, so a host directory is mounted there, with `--user` of its owner:

```sh
CA_URL=https://pki.example.com:8443/servers
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work -e SIMPLE_CA_TOKEN \
  --entrypoint request-cert simple-ca "$CA_URL" web.example.com
```

With [encrypted private keys](usage.md#encrypted-private-keys), a container without a terminal
gets the password from a file, mounted read-only and readable by the user of the container, and
named by `SIMPLE_CA_KEY_PASSWORD_FILE`:

```sh
KEY_PASSWORD_FILE=$HOME/.config/simple-ca/key-password
docker run -d --rm -p 8080:8080 -v simple-ca:/data \
  -v "$KEY_PASSWORD_FILE:/run/secrets/key-password:ro" \
  -e SIMPLE_CA_KEY_PASSWORD_FILE=/run/secrets/key-password simple-ca serve --address 0.0.0.0
```

## Site

The image holds no guides, release archives or apt repository. `serve` serves those of a
[site](serve.md#site) directory written by `./build.py site --serve`, mounted read-only into the
container and readable by the user of the container, with `--site`:

```sh
IMAGE=${SIMPLE_CA_REGISTRY:+$SIMPLE_CA_REGISTRY/}simple-ca

./build.py site --serve --binaries
docker run -d --rm --name simple-ca -p 8080:8080 -v simple-ca:/data \
  -v "$PWD/site:/srv/simple-ca/site:ro" "$IMAGE" serve --address 0.0.0.0 --site /srv/simple-ca/site
```

With `--binaries`, the site needs the release archives and the apt repository of the version, see
[Development](development.md#site).

## Docker Compose

`examples/compose.yaml` runs the image of `./build.py docker build` as the service `simple-ca`,
with
`serve` on port 8080 and the CA directory in the named volume `simple-ca`. The other
commands run in the same volume with `docker compose run`, whose arguments replace the command of
the service:

```sh
./build.py docker build
docker compose -f examples/compose.yaml run --rm simple-ca ca create \
  --ca-url http://pki.example.com:8080 "My Root CA"
docker compose -f examples/compose.yaml run --rm simple-ca ca create \
  --issuing-ca servers "My Servers CA"
docker compose -f examples/compose.yaml run --rm simple-ca token create \
  --scope tokens --scope certs --scope audit admin
docker compose -f examples/compose.yaml up -d
```

The index page is at `http://pki.example.com:8080/`. The token, certificate and audit pages are
served with `--webui`, which is added to `command` of `examples/compose.yaml`; they ask for the
token `admin`. For an image of a registry, `image` names it, such as
`registry.example.com/simple-ca:latest` for `./build.py docker push --registry
registry.example.com`.

`serve` writes every record of its [log](serve.md), its start, pages, warnings, errors, requests
and [audit records](audit.md), to the standard error, so
`docker compose -f examples/compose.yaml logs simple-ca` shows them; the audit records also go
to `audit.log`, in the volume unless `audit.file` of `simple-ca.json` names another path. The
records of the commands of `docker compose run` are in `audit.log` alone.

## Kubernetes

`kubernetes/kubernetes.yaml` runs the same image in Kubernetes: the claim `simple-ca` holds the CA
directory, and the Deployment `simple-ca` runs `serve` on it, behind the Service
`simple-ca` on port 8080. Before `serve` starts, its init container creates what the CA
directory lacks, so it does nothing on later starts:

- the root CA `SIMPLE_CA_ROOT_NAME`;
- the issuing CA `SIMPLE_CA_ISSUING_CA`, named `SIMPLE_CA_ISSUING_NAME`, when it is set.

The init container runs the image `simple-ca-init`: `kubernetes/simple-ca-init.sh` with busybox and
the `simple-ca` executable of the image `simple-ca`, which `IMAGE` names, `simple-ca:latest` by
default:

```sh
./build.py docker build
docker buildx build -t simple-ca-init:latest kubernetes
kubectl apply -f kubernetes/kubernetes.yaml
kubectl port-forward service/simple-ca 8080:8080
```

With the port forwarded, the index page is at `http://127.0.0.1:8080/`. The token, certificate and
audit pages are served with `--webui`, which is added to `args` of the Deployment. A token of the
pages is made when one is needed, in the running container:

```sh
kubectl exec deployment/simple-ca -- \
  simple-ca token create --valid 8h --scope tokens --scope certs --scope audit alice
```

The nodes of the cluster must have both images; for images
of a registry, `image` names them, and `--build-arg IMAGE=registry.example.com/simple-ca:latest`
builds the init image on the image of the registry.
