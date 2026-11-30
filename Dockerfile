FROM caddy:2.11.9-builder AS builder

COPY clienthello /src/clienthello
RUN cd /src/clienthello && go vet ./... && go test ./...

RUN xcaddy build \
    --with github.com/WeidiDeng/caddy-cloudflare-ip \
    --with github.com/mholt/caddy-ratelimit \
    --with github.com/caddyserver/transform-encoder \
    --with github.com/caddy-dns/cloudflare \
    --with github.com/fedorov-xyz/caddy-custom/clienthello=/src/clienthello

FROM caddy:2.11.9

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
