package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

type Config struct {
	ListenAddr   string
	CertFile     string
	KeyFile      string
	Socks5Proxy  string
	CertTTL      time.Duration
	InnerTimeout time.Duration
	RedirectURL  string
}

type CertCache struct {
	mu       sync.Mutex
	cert     *tls.Certificate
	loadedAt time.Time
	certFile string
	keyFile  string
	ttl      time.Duration
}

func NewCertCache(certFile, keyFile string, ttl time.Duration) *CertCache {
	return &CertCache{certFile: certFile, keyFile: keyFile, ttl: ttl}
}

func (c *CertCache) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cert == nil || time.Since(c.loadedAt) > c.ttl {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				log.Printf("cert reload failed, serving stale: %v", err)
				return c.cert, nil
			}
			return nil, fmt.Errorf("failed to load certificate: %w", err)
		}
		c.cert = &cert
		c.loadedAt = time.Now()
	}

	return c.cert, nil
}

// mockConn is a minimal net.Conn used to feed data into tls.Server during
// SNI extraction. Writes are discarded; deadline methods are no-ops.
type mockConn struct {
	reader io.Reader
}

func (m *mockConn) Read(b []byte) (int, error)         { return m.reader.Read(b) }
func (m *mockConn) Write(b []byte) (int, error)        { return len(b), nil }
func (m *mockConn) Close() error                       { return nil }
func (m *mockConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (m *mockConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (m *mockConn) SetDeadline(_ time.Time) error      { return nil }
func (m *mockConn) SetReadDeadline(_ time.Time) error  { return nil }
func (m *mockConn) SetWriteDeadline(_ time.Time) error { return nil }

// captureSNI reads a TLS ClientHello from r, extracts the SNI, and returns
// all bytes consumed so they can be replayed to the upstream.
func captureSNI(r io.Reader) (sni string, captured []byte, err error) {
	var buf bytes.Buffer
	tee := io.TeeReader(r, &buf)
	mc := &mockConn{reader: tee}
	tlsConn := tls.Server(mc, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hello.ServerName
			return nil, fmt.Errorf("SNI captured")
		},
	})
	_ = tlsConn.Handshake()
	return sni, buf.Bytes(), nil
}

func sendHTTPRedirect(w io.Writer, location string) {
	body := "<html><head><title>Moved</title></head><body>Redirecting to <a href=\"" +
		location + "\">" + location + "</a></body></html>"
	fmt.Fprintf(w,
		"HTTP/1.1 301 Moved Permanently\r\n"+
			"Location: %s\r\n"+
			"Content-Type: text/html; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n"+
			"\r\n%s",
		location, len(body), body)
}

// isValidSignalDomain returns true for *.signal.org subdomains.
func isValidSignalDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.HasSuffix(h, ".signal.org")
}

func newDialer(socks5Addr string) (proxy.Dialer, error) {
	if socks5Addr == "" {
		return proxy.Direct, nil
	}
	return proxy.SOCKS5("tcp", socks5Addr, nil, proxy.Direct)
}

func handleConn(conn net.Conn, cfg *Config, cache *CertCache) {
	defer conn.Close()

	outerTLSCfg := &tls.Config{GetCertificate: cache.GetCertificate}
	tlsOuter := tls.Server(conn, outerTLSCfg)
	defer tlsOuter.Close()

	conn.SetReadDeadline(time.Now().Add(cfg.InnerTimeout))

	var first [1]byte
	if _, err := io.ReadFull(tlsOuter, first[:]); err != nil {
		return
	}

	if first[0] != 0x16 {
		conn.SetReadDeadline(time.Time{})
		if cfg.RedirectURL != "" {
			sendHTTPRedirect(tlsOuter, cfg.RedirectURL)
		}
		return
	}

	inner := io.MultiReader(bytes.NewReader(first[:]), tlsOuter)
	sni, captured, _ := captureSNI(inner)
	conn.SetReadDeadline(time.Time{})

	if !isValidSignalDomain(sni) {
		log.Printf("rejected SNI %q from %s", sni, conn.RemoteAddr())
		return
	}

	dialer, err := newDialer(cfg.Socks5Proxy)
	if err != nil {
		log.Printf("dialer error: %v", err)
		return
	}

	target := sni + ":443"
	upstream, err := dialer.Dial("tcp", target)
	if err != nil {
		log.Printf("dial %s: %v", target, err)
		return
	}
	defer upstream.Close()

	if _, err := upstream.Write(captured); err != nil {
		log.Printf("write captured to %s: %v", target, err)
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(upstream, tlsOuter) }()
	go func() { defer wg.Done(); io.Copy(tlsOuter, upstream) }()
	wg.Wait()
}

func main() {
	var cfg Config

	flag.StringVar(&cfg.ListenAddr, "listen", ":443", "listen address")
	flag.StringVar(&cfg.CertFile, "cert", "", "TLS certificate file (PEM, required)")
	flag.StringVar(&cfg.KeyFile, "key", "", "TLS private key file (PEM, required)")
	flag.StringVar(&cfg.Socks5Proxy, "socks5", "", "SOCKS5 proxy address (empty = direct)")
	flag.DurationVar(&cfg.CertTTL, "cert-ttl", 10*time.Second, "certificate cache TTL")
	flag.DurationVar(&cfg.InnerTimeout, "inner-timeout", 5*time.Second, "inner TLS ClientHello read timeout")
	flag.StringVar(&cfg.RedirectURL, "location", "", "redirect URL for plain HTTP requests (optional)")
	flag.Parse()

	if cfg.CertFile == "" || cfg.KeyFile == "" {
		log.Fatal("-cert and -key are required")
	}

	cache := NewCertCache(cfg.CertFile, cfg.KeyFile, cfg.CertTTL)

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", cfg.ListenAddr, err)
	}
	log.Printf("signal-proxy listening on %s", cfg.ListenAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handleConn(conn, &cfg, cache)
	}
}
