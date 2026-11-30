package clienthello

import (
	"net/http"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// HeaderName carries base64 of the full ClientHello TLS record (5-byte record
// header included). Absent on HTTP/3, plain HTTP and hellos split across records
const HeaderName = "X-TLS-ClientHello"

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("client_hello", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("client_hello", httpcaddyfile.Before, "reverse_proxy")
}

// Handler sets X-TLS-ClientHello on the request, always dropping a
// client-supplied one first
type Handler struct{}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.client_hello",
		New: func() caddy.Module { return new(Handler) },
	}
}

func (Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	r.Header.Del(HeaderName)
	// HTTP/3 has no TCP conn; its UDP RemoteAddr must not match a TCP one
	if r.TLS != nil && r.ProtoMajor < 3 {
		if hello, ok := lookupHello(r.RemoteAddr); ok {
			r.Header.Set(HeaderName, hello)
		}
	}
	return next.ServeHTTP(w, r)
}

func (*Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // directive name
	if d.NextArg() || d.NextBlock(0) {
		return d.Err("client_hello takes no options")
	}
	return nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var handler Handler
	err := handler.UnmarshalCaddyfile(h.Dispenser)
	return handler, err
}

var (
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
