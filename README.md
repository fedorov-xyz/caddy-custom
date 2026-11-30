# caddy-custom

Caddy with extra modules, published as `ghcr.io/fedorov-xyz/caddy-custom:<tag>` on a `v*` tag.

## clienthello

Forwards the raw TLS ClientHello of the connection to the upstream as `X-TLS-ClientHello`:
base64 of the whole TLS record, 5-byte record header included. A client-supplied header
with that name is always dropped. The backend computes JA4 and anything else from it.

```caddyfile
{
	servers :443 {
		protocols h1 h2 # no ClientHello on HTTP/3
		listener_wrappers {
			client_hello # must come before tls
			tls
		}
	}
}

example.com {
	client_hello
	reverse_proxy backend:8080
}
```

The header is absent on HTTP/3, plain HTTP and a ClientHello split across several
TLS records (larger than 16 KB). Memory: about 2 KB per open TLS connection,
released when the connection closes.
