// Package clienthello forwards the raw TLS ClientHello of a connection to the
// upstream as the X-TLS-ClientHello request header (base64 of the TLS record).
//
// The listener wrapper must sit before `tls` in listener_wrappers: it peeks the
// first record off the TCP stream without consuming it, so the TLS handshake
// reads exactly the same bytes.
package clienthello

import (
	"bufio"
	"encoding/base64"
	"net"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func init() {
	caddy.RegisterModule(ListenerWrapper{})
}

const (
	recordHeaderLen = 5
	// RFC 8446 5.1: TLSPlaintext.length must not exceed 2^14
	maxRecordLen = 1 << 14

	recordTypeHandshake   = 0x16
	handshakeClientHello  = 0x01
	handshakeHeaderLength = 4
)

// Caddy doesn't put the net.Conn into the request context, so the handler finds
// the hello by RemoteAddr, which is unique among live TCP connections. Package
// level, not per module instance: across a config reload old connections keep
// being served while new wrappers are provisioned
var hellos sync.Map // RemoteAddr string -> *conn

// ListenerWrapper captures the ClientHello of every accepted connection
type ListenerWrapper struct{}

func (ListenerWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.client_hello",
		New: func() caddy.Module { return new(ListenerWrapper) },
	}
}

func (ListenerWrapper) WrapListener(ln net.Listener) net.Listener {
	return &listener{Listener: ln}
}

func (*ListenerWrapper) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // directive name
	if d.NextArg() || d.NextBlock(0) {
		return d.Err("client_hello listener wrapper takes no options")
	}
	return nil
}

type listener struct {
	net.Listener
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &conn{Conn: c, addr: c.RemoteAddr().String()}, nil
}

type conn struct {
	net.Conn
	addr string

	// Read is not called concurrently: crypto/tls serializes reads
	captured bool
	// holds the peeked hello until the handshake consumes it, then dropped so
	// later reads go straight to the socket
	buf *bufio.Reader

	hello string // set once before the handshake reads, then read-only
}

func (c *conn) Read(b []byte) (int, error) {
	if !c.captured {
		c.captured = true
		c.buf = bufio.NewReaderSize(c.Conn, recordHeaderLen+maxRecordLen)
		c.capture()
	}
	if c.buf != nil {
		if c.buf.Buffered() > 0 {
			return c.buf.Read(b) // copies from the buffer only, no socket read
		}
		// a peek error (EOF, deadline) is dropped with the buffer: the socket
		// returns it again on the next read
		c.buf = nil
	}
	return c.Conn.Read(b)
}

// capture never consumes bytes and never fails the connection: anything that
// doesn't look like a complete ClientHello in a single record is passed through
// as is, without the header
func (c *conn) capture() {
	hdr, err := c.buf.Peek(recordHeaderLen)
	if err != nil || hdr[0] != recordTypeHandshake {
		return
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n < handshakeHeaderLength || n > maxRecordLen {
		return
	}
	rec, err := c.buf.Peek(recordHeaderLen + n)
	if err != nil {
		return
	}
	body := rec[recordHeaderLen:]
	msgLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	// a hello split across several records is rare (>16 KB) and we'd forward
	// half of it, so skip it
	if body[0] != handshakeClientHello || handshakeHeaderLength+msgLen > n {
		return
	}
	c.hello = base64.StdEncoding.EncodeToString(rec)
	hellos.Store(c.addr, c)
}

func (c *conn) Close() error {
	hellos.CompareAndDelete(c.addr, c)
	return c.Conn.Close()
}

func lookupHello(remoteAddr string) (string, bool) {
	v, ok := hellos.Load(remoteAddr)
	if !ok {
		return "", false
	}
	return v.(*conn).hello, true
}

var (
	_ caddy.ListenerWrapper = (*ListenerWrapper)(nil)
	_ caddyfile.Unmarshaler = (*ListenerWrapper)(nil)
)
