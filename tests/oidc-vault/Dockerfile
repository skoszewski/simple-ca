# The image of the simple-ca and tests containers of the OIDC Vault suite: simple-ca and
# request-cert, compiled by make image, from linux-<arch>/ of the additional build context programs,
# beside Python, openssl and the suite files. The work directory /work is the volume the two
# containers share.

FROM python:3-slim
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home tester \
    && install -d -o 1000 -g 1000 /work
COPY --from=programs linux-${TARGETARCH}/simple-ca linux-${TARGETARCH}/request-cert /usr/local/bin/
COPY run.py vault.py checks.py /suite/
USER 1000:1000
WORKDIR /suite
