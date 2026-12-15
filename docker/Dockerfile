# Vivek A lab images. Not published.
# debian:bookworm-slim pinned 2026-12-15 from the registry manifest list.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        perl \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

RUN curl -fsSL -o /tmp/openssl.tar.gz \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c - \
    && mkdir -p /tmp/src \
    && tar -xzf /tmp/openssl.tar.gz -C /tmp/src --strip-components=1 \
    && cd /tmp/src \
    && ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl --libdir=lib no-shared \
    && make -j"$(nproc)" \
    && make install_sw \
    && rm -rf /tmp/src /tmp/openssl.tar.gz

ARG NGINX_VERSION=1.30.9
ARG NGINX_SHA256=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039

RUN curl -fsSL -o /tmp/nginx.tar.gz \
        "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
    && echo "${NGINX_SHA256}  /tmp/nginx.tar.gz" | sha256sum -c - \
    && mkdir -p /tmp/nginx \
    && tar -xzf /tmp/nginx.tar.gz -C /tmp/nginx --strip-components=1 \
    && cd /tmp/nginx \
    && ./configure \
        --prefix=/opt/nginx \
        --with-http_ssl_module \
        --without-http_rewrite_module \
        --with-cc-opt="-I/opt/openssl/include" \
        --with-ld-opt="-L/opt/openssl/lib -Wl,-Bstatic -lssl -lcrypto -Wl,-Bdynamic -lpthread -ldl" \
    && make -j"$(nproc)" \
    && make install \
    && rm -rf /tmp/nginx /tmp/nginx.tar.gz

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS nginx

COPY --from=build /opt/openssl /opt/openssl
COPY --from=build /opt/nginx /opt/nginx
COPY openssl.cnf /opt/openssl/openssl.cnf
COPY nginx-entrypoint.sh /usr/local/bin/nginx-entrypoint.sh

RUN chmod 0755 /usr/local/bin/nginx-entrypoint.sh \
    && useradd --system --no-create-home --shell /usr/sbin/nologin viveka \
    && mkdir -p /opt/nginx/logs \
    && chmod 1777 /tmp /opt/nginx/logs

ENV PATH="/opt/openssl/bin:/opt/nginx/sbin:${PATH}"
USER viveka
EXPOSE 4433
ENTRYPOINT ["/usr/local/bin/nginx-entrypoint.sh"]

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS openssl

COPY --from=build /opt/openssl /opt/openssl
COPY openssl.cnf /opt/openssl/openssl.cnf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 0755 /usr/local/bin/entrypoint.sh \
    && useradd --system --no-create-home --shell /usr/sbin/nologin viveka \
    && chmod 1777 /tmp

ENV PATH="/opt/openssl/bin:${PATH}"
ENV LD_LIBRARY_PATH="/opt/openssl/lib"
USER viveka
EXPOSE 4433
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
