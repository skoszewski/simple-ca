# The image of the simple-ca and tests containers of the OIDC Vault suite: simple-ca and
# request-cert built from the Go module of the additional build context src, beside Python,
# openssl and the suite files. The work directory /work is the volume the two containers share.

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY --from=src go.mod go.sum ./
RUN go mod download
COPY --from=src *.go ./
COPY --from=src cmd/request-cert ./cmd/request-cert
COPY --from=src pkg ./pkg
COPY --from=src assets ./assets
COPY --from=src templates ./templates
ENV CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH}
RUN --mount=type=tmpfs,target=/tmp \
    go build -trimpath -o /out/simple-ca . \
    && go build -trimpath -o /out/request-cert ./cmd/request-cert

FROM python:3-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home tester \
    && install -d -o 1000 -g 1000 /work
COPY --from=build /out/simple-ca /out/request-cert /usr/local/bin/
COPY run.py vault.py checks.py /suite/
USER 1000:1000
WORKDIR /suite
