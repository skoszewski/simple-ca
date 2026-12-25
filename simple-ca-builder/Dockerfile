# The image simple-ca-builder, whose /usr/local/bin/build-repo.sh builds the signed flat apt repository;
# see docs/development.md.

FROM ubuntu:26.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        apt-utils \
        gnupg \
 && rm -rf /var/lib/apt/lists/*
COPY build-repo.sh /usr/local/bin/
