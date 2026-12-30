# Go crypto/tls lab server. The tarball checksum is from https://go.dev/dl/?mode=json
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG GO_VERSION=1.27.5
ARG GO_SHA256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91

RUN curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
    && echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c - \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm /tmp/go.tgz

WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -o /usr/local/bin/viveka-tls .

RUN useradd --system --no-create-home --shell /usr/sbin/nologin viveka
USER viveka
EXPOSE 4433
ENTRYPOINT ["/usr/local/bin/viveka-tls"]
