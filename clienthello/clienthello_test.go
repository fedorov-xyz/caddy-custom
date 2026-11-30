package clienthello

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// a broken wrapper tends to hang the handshake rather than fail it
const testTimeout = 5 * time.Second

func serverTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// listen returns the wrapped raw listener and a channel of accepted conns
func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ListenerWrapper{}.WrapListener(ln)
}

// recordingConn keeps everything the client wrote; chunk > 0 splits each
// write into TCP segments of that size
type recordingConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
	chunk   int
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(b)
	c.mu.Unlock()
	if c.chunk == 0 {
		return c.Conn.Write(b)
	}
	for i := 0; i < len(b); i += c.chunk {
		end := min(i+c.chunk, len(b))
		if _, err := c.Conn.Write(b[i:end]); err != nil {
			return i, err
		}
		time.Sleep(time.Millisecond)
	}
	return len(b), nil
}

func (c *recordingConn) firstRecord(t *testing.T) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.written.Bytes()
	if len(w) < recordHeaderLen {
		t.Fatalf("client wrote %d bytes", len(w))
	}
	n := int(w[3])<<8 | int(w[4])
	return bytes.Clone(w[:recordHeaderLen+n])
}

func waitGone(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := lookupHello(addr); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("hello for %s still stored after close", addr)
}

// Full TLS handshake through the wrapper, then a bulk echo: the stored hello is
// byte-for-byte what the client sent, and the stream after it is untouched
func TestTLSHandshakeAndStream(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chunk int
		max   uint16
	}{
		{"tls13 single write", 0, tls.VersionTLS13},
		{"tls12 single write", 0, tls.VersionTLS12},
		{"tls13 hello in 1-byte segments", 1, tls.VersionTLS13},
		{"tls13 hello in 7-byte segments", 7, tls.VersionTLS13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln := tls.NewListener(listen(t), serverTLSConfig(t))

			serverDone := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					serverDone <- err
					return
				}
				c.SetDeadline(time.Now().Add(testTimeout))
				_, err = io.Copy(c, c)
				c.Close()
				serverDone <- err
			}()

			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			raw.SetDeadline(time.Now().Add(testTimeout))
			rec := &recordingConn{Conn: raw, chunk: tc.chunk}
			client := tls.Client(rec, &tls.Config{
				ServerName:         "example.test",
				InsecureSkipVerify: true,
				MaxVersion:         tc.max,
				NextProtos:         []string{"h2", "http/1.1"},
			})
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			rec.chunk = 0 // only the hello needs splitting, keep the bulk part fast

			addr := raw.LocalAddr().String()
			got, ok := lookupHello(addr)
			if !ok {
				t.Fatal("no hello stored")
			}
			want := base64.StdEncoding.EncodeToString(rec.firstRecord(t))
			if got != want {
				t.Fatalf("stored hello differs from the one sent\n got %s\nwant %s", got, want)
			}

			payload := make([]byte, 1<<20)
			rand.Read(payload)
			go func() { client.Write(payload) }()
			echoed := make([]byte, len(payload))
			if _, err := io.ReadFull(client, echoed); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(echoed, payload) {
				t.Fatal("stream corrupted after the hello")
			}

			client.Close()
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
			waitGone(t, addr)
		})
	}
}

// Bytes that aren't a complete single-record ClientHello reach the reader
// unchanged and nothing is stored
func TestPassthrough(t *testing.T) {
	bigRecord := append([]byte{0x16, 0x03, 0x01, 0x40, 0x01}, make([]byte, maxRecordLen+1)...)
	// handshake record claiming a 0x200-byte ClientHello in a 0x10-byte record
	splitHello := append([]byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x02, 0x00}, make([]byte, 12)...)
	appData := append([]byte{0x17, 0x03, 0x03, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04}, make([]byte, 4)...)
	serverHello := append([]byte{0x16, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04}, make([]byte, 4)...)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"plain http", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")},
		{"single byte", []byte{0x16}},
		{"truncated record header", []byte{0x16, 0x03, 0x01}},
		{"truncated record body", []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00}},
		{"record longer than 2^14", bigRecord},
		{"hello split across records", splitHello},
		{"not a client hello", serverHello},
		{"client hello bytes in an application data record", appData},
		{"empty record", []byte{0x16, 0x03, 0x01, 0x00, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln := listen(t)
			result := make(chan []byte, 1)
			addrCh := make(chan string, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					result <- nil
					return
				}
				addrCh <- c.RemoteAddr().String()
				c.SetReadDeadline(time.Now().Add(testTimeout))
				// small reads exercise the buffered path
				var got bytes.Buffer
				buf := make([]byte, 3)
				for {
					n, err := c.Read(buf)
					got.Write(buf[:n])
					if err != nil {
						break
					}
				}
				if _, ok := lookupHello(c.RemoteAddr().String()); ok {
					t.Error("hello stored for non-hello data")
				}
				c.Close()
				result <- got.Bytes()
			}()

			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c.Write(tc.data)
			c.(*net.TCPConn).CloseWrite()
			got := <-result
			c.Close()
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("got %d bytes, want %d unchanged", len(got), len(tc.data))
			}
			waitGone(t, <-addrCh)
		})
	}
}

// A client that sends part of a record and stalls must not block past the
// read deadline the server set
func TestReadDeadlineDuringPeek(t *testing.T) {
	ln := listen(t)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, 64)
		var readErr error
		for readErr == nil {
			_, readErr = c.Read(buf)
		}
		errCh <- readErr
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01})

	select {
	case err := <-errCh:
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("want timeout, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read blocked past the deadline")
	}
}

// Closing a stale conn must not drop the entry of a newer conn with the same addr
func TestCloseRemovesOnlyOwnEntry(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	older := &conn{Conn: a1, addr: "1.2.3.4:5", hello: "old"}
	newer := &conn{Conn: b1, addr: "1.2.3.4:5", hello: "new"}
	hellos.Store(older.addr, newer)

	older.Close()
	if got, _ := lookupHello("1.2.3.4:5"); got != "new" {
		t.Fatalf("got %q, want the newer conn's hello", got)
	}
	newer.Close()
	if _, ok := lookupHello("1.2.3.4:5"); ok {
		t.Fatal("entry left after its conn closed")
	}
}

func TestHandler(t *testing.T) {
	const addr = "10.0.0.1:4444"
	stored := &conn{addr: addr, hello: "aGVsbG8="}
	hellos.Store(addr, stored)
	defer hellos.Delete(addr)

	for _, tc := range []struct {
		name       string
		remoteAddr string
		tls        bool
		protoMajor int
		want       string
	}{
		{"tls h2 with captured hello", addr, true, 2, "aGVsbG8="},
		{"tls h1", addr, true, 1, "aGVsbG8="},
		{"forged header, no hello for addr", "10.0.0.2:1", true, 2, ""},
		{"forged header over plain http", addr, false, 1, ""},
		{"forged header over http3", addr, true, 3, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
			req.RemoteAddr = tc.remoteAddr
			req.ProtoMajor = tc.protoMajor
			if !tc.tls {
				req.TLS = nil
			}
			req.Header.Set(HeaderName, "forged")

			var got []string
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				got = r.Header.Values(HeaderName)
				return nil
			})
			if err := (Handler{}).ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0] != tc.want) {
				t.Fatalf("header = %q, want %q", got, tc.want)
			}
		})
	}
}
