# simple-ca in a container: the static executable on distroless, run as the user and group 1000,
# the first user of Ubuntu, with the CA directory /data on a volume. Without arguments it runs
# serve on port 8080; with arguments it runs them as a command, such as "ca create NAME". The Go
# client of the signing API, request-cert, token-setup, which exchanges a setup code, request-token,
# the client of /api/federation-token and of the clouds, and simple-ca-wif, which sets up Google
# workload identity federation for the CA, are installed beside it.
#
# The build context holds the programs, compiled by make image, in linux-<arch>/ of each architecture.

FROM scratch AS data
WORKDIR /data

FROM gcr.io/distroless/static-debian13
ARG TARGETARCH
COPY linux-${TARGETARCH}/simple-ca linux-${TARGETARCH}/request-cert linux-${TARGETARCH}/token-setup \
     linux-${TARGETARCH}/request-token linux-${TARGETARCH}/simple-ca-wif /usr/local/bin/
# A new named volume takes the owner of /data, so the user 1000 can write the CA to it.
COPY --from=data --chown=1000:1000 /data /data
USER 1000:1000
ENV SIMPLE_CA_DIR=/data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/simple-ca"]
CMD ["serve", "--address", "0.0.0.0", "--port", "8080"]
