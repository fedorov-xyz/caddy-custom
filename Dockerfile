# Builder runs natively on the CI host and cross-compiles for each target arch:
# under QEMU the arm64 build of Caddy alone took most of the job
FROM --platform=$BUILDPLATFORM caddy:2.11.9-builder AS builder

ARG TARGETOS
ARG TARGETARCH

COPY clienthello /src/clienthello

RUN GOOS=$TARGETOS GOARCH=$TARGETARCH xcaddy build \
    --with github.com/WeidiDeng/caddy-cloudflare-ip \
    --with github.com/mholt/caddy-ratelimit \
    --with github.com/caddyserver/transform-encoder \
    --with github.com/caddy-dns/cloudflare \
    --with github.com/fedorov-xyz/caddy-custom/clienthello=/src/clienthello

FROM caddy:2.11.9

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
