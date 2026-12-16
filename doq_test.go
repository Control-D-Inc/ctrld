package ctrld

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// testCertificate represents a test certificate with its components
type testCertificate struct {
	cert     *x509.Certificate
	tlsCert  tls.Certificate
	template *x509.Certificate
}

// generateTestCertificate creates a self-signed certificate for testing
func generateTestCertificate(t *testing.T) *testCertificate {
	t.Helper()

	// Generate private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate private key: %v", err)
	}

	// Create certificate template
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test Org"},
			CommonName:   "Test CA",
		},
		Issuer: pkix.Name{
			Organization: []string{"Test Issuer Org"},
			CommonName:   "Test Issuer CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	// Create certificate
	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	// Create TLS certificate
	tlsCert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  privateKey,
	}

	return &testCertificate{
		cert:     cert,
		tlsCert:  tlsCert,
		template: template,
	}
}

// testQUICServer is a structure representing a test QUIC server for handling connections and streams.
// listener is the QUIC listener used to accept incoming connections.
// cert is the x509 certificate used by the server for authentication.
// addr is the address on which the test server is running.
type testQUICServer struct {
	listener *quic.Listener
	cert     *x509.Certificate
	addr     string
}

// newTestQUICServer creates and initializes a test QUIC server with TLS configuration and starts accepting connections.
func newTestQUICServer(t *testing.T) *testQUICServer {
	t.Helper()

	testCert := generateTestCertificate(t)

	// Create TLS config
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{testCert.tlsCert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS12,
	}

	// Create QUIC listener
	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, nil)
	if err != nil {
		t.Fatalf("failed to create QUIC listener: %v", err)
	}

	server := &testQUICServer{
		listener: listener,
		cert:     testCert.cert,
		addr:     listener.Addr().String(),
	}

	// Start handling connections
	go server.serve(t)

	// Add cleanup
	t.Cleanup(func() {
		listener.Close()
	})

	return server
}

// serve handles incoming connections on the QUIC listener and delegates them to connection handlers in separate goroutines.
func (s *testQUICServer) serve(t *testing.T) {
	for {
		conn, err := s.listener.Accept(context.Background())
		if err != nil {
			// Check if the error is due to the listener being closed
			if strings.Contains(err.Error(), "server closed") {
				return
			}
			t.Logf("failed to accept connection: %v", err)
			continue
		}

		go s.handleConnection(t, conn)
	}
}

// handleConnection manages an individual QUIC connection by accepting and handling incoming streams in separate goroutines.
func (s *testQUICServer) handleConnection(t *testing.T, conn *quic.Conn) {
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}

		go s.handleStream(t, stream)
	}
}

// handleStream processes a single QUIC stream, reads DNS messages, generates a response, and sends it back to the client.
func (s *testQUICServer) handleStream(t *testing.T, stream *quic.Stream) {
	defer stream.Close()

	// Read length (2 bytes)
	lenBuf := make([]byte, 2)
	_, err := stream.Read(lenBuf)
	if err != nil {
		t.Logf("failed to read message length: %v", err)
		return
	}
	msgLen := uint16(lenBuf[0])<<8 | uint16(lenBuf[1])

	// Read message
	msgBuf := make([]byte, msgLen)
	_, err = stream.Read(msgBuf)
	if err != nil {
		t.Logf("failed to read message: %v", err)
		return
	}

	// Parse DNS message
	msg := new(dns.Msg)
	if err := msg.Unpack(msgBuf); err != nil {
		t.Logf("failed to unpack DNS message: %v", err)
		return
	}

	// Create response
	response := new(dns.Msg)
	response.SetReply(msg)
	response.Authoritative = true

	// Add a test answer
	if len(msg.Question) > 0 && msg.Question[0].Qtype == dns.TypeA {
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   msg.Question[0].Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    300,
			},
			A: net.ParseIP("192.0.2.1"), // TEST-NET-1 address
		})
	}

	// Pack response
	respBytes, err := response.Pack()
	if err != nil {
		t.Logf("failed to pack response: %v", err)
		return
	}

	// Write length
	respLen := uint16(len(respBytes))
	_, err = stream.Write([]byte{byte(respLen >> 8), byte(respLen & 0xFF)})
	if err != nil {
		t.Logf("failed to write response length: %v", err)
		return
	}

	// Write response
	_, err = stream.Write(respBytes)
	if err != nil {
		t.Logf("failed to write response: %v", err)
		return
	}
}

// malformedDoQServer is a test QUIC server that drains the client's DoQ
// request and writes caller-supplied raw bytes back. The bytes are not
// required to be a well-framed DoQ response, which is what lets the
// regression tests exercise malformed-response handling.
type malformedDoQServer struct {
	listener *quic.Listener
	cert     *x509.Certificate
	addr     string
	response []byte
}

func newMalformedDoQServer(t *testing.T, response []byte) *malformedDoQServer {
	t.Helper()

	testCert := generateTestCertificate(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{testCert.tlsCert},
		NextProtos:   []string{"doq"},
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, nil)
	if err != nil {
		t.Fatalf("failed to create QUIC listener: %v", err)
	}

	s := &malformedDoQServer{
		listener: listener,
		cert:     testCert.cert,
		addr:     listener.Addr().String(),
		response: response,
	}

	go s.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return s
}

func (s *malformedDoQServer) serve() {
	for {
		conn, err := s.listener.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *malformedDoQServer) handleConn(conn *quic.Conn) {
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go s.handleStream(stream)
	}
}

func (s *malformedDoQServer) handleStream(stream *quic.Stream) {
	defer stream.Close()

	// Drain the client's DoQ-framed request so the client's writes complete
	// cleanly before we reply with our attacker-controlled bytes. Using
	// io.ReadFull because a single Read on a QUIC stream may return short.
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		return
	}
	msgLen := uint16(lenBuf[0])<<8 | uint16(lenBuf[1])
	if msgLen > 0 {
		discard := make([]byte, msgLen)
		if _, err := io.ReadFull(stream, discard); err != nil {
			return
		}
	}

	if len(s.response) > 0 {
		_, _ = stream.Write(s.response)
	}
}

// newMalformedDoQUpstream builds an UpstreamConfig wired to a local
// malformed test server with the test certificate trusted via a custom
// cert pool. We bypass SetupBootstrapIP by setting BootstrapIP directly,
// so the pool dials 127.0.0.1 without any DNS lookup.
func newMalformedDoQUpstream(t *testing.T, cert *x509.Certificate, addr string) *UpstreamConfig {
	t.Helper()

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split host/port %q: %v", addr, err)
	}

	uc := &UpstreamConfig{
		Name:        "doq-malformed",
		Type:        ResolverTypeDOQ,
		Endpoint:    addr,
		Domain:      host,
		BootstrapIP: host,
		Timeout:     2000,
	}
	uc.SetCertPool(pool)
	return uc
}

// TestDoQResolve_MalformedResponse verifies that DoQ upstream
// responses violating RFC 9250 framing — fewer than 2 bytes, or a
// length prefix declaring more payload than was received — return a
// handled error instead of panicking on the length-prefix slice.
func TestDoQResolve_MalformedResponse(t *testing.T) {
	tests := []struct {
		name     string
		response []byte
	}{
		// Empty stream is already handled via io.EOF; locked in so a
		// future change that drops that branch is caught.
		{"empty response", nil},

		// One byte: too short to hold the 2-octet length prefix.
		{"single byte response", []byte{0x00}},

		// Length prefix declares 16 bytes; payload is absent.
		{"length prefix only", []byte{0x00, 0x10}},

		// Length prefix declares 65535 bytes; only 1 byte of payload
		// arrived.
		{"length prefix larger than payload", []byte{0xFF, 0xFF, 0x00}},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newMalformedDoQServer(t, tt.response)
			uc := newMalformedDoQUpstream(t, server.cert, server.addr)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			pool := newDOQConnPool(uc, []string{"127.0.0.1"})
			t.Cleanup(pool.CloseIdleConnections)

			msg := new(dns.Msg)
			msg.SetQuestion("example.com.", dns.TypeA)
			msg.RecursionDesired = true

			answer, err := pool.Resolve(ctx, msg)
			if err == nil {
				t.Fatalf("Resolve unexpectedly succeeded for malformed response %v; answer=%v", tt.response, answer)
			}
			if answer != nil {
				t.Fatalf("Resolve returned non-nil answer alongside error: answer=%v err=%v", answer, err)
			}
		})
	}
}

// strictDoQServer accepts DoQ queries but defers the response until the
// client signals end-of-request with STREAM FIN, as required by RFC 9250
// section 4.2. It exists to lock in the fix for
// github.com/Control-D-Inc/ctrld/issues/309 where a client
// that never closes its send side caused the server to wait forever and the
// client to churn through reconnects.
type strictDoQServer struct {
	listener *quic.Listener
	cert     *x509.Certificate
	addr     string
}

func newStrictDoQServer(t *testing.T) *strictDoQServer {
	t.Helper()

	testCert := generateTestCertificate(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{testCert.tlsCert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS12,
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, nil)
	if err != nil {
		t.Fatalf("failed to create QUIC listener: %v", err)
	}

	s := &strictDoQServer{
		listener: listener,
		cert:     testCert.cert,
		addr:     listener.Addr().String(),
	}
	go s.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return s
}

func (s *strictDoQServer) serve() {
	for {
		conn, err := s.listener.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *strictDoQServer) handleConn(conn *quic.Conn) {
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go s.handleStream(stream)
	}
}

func (s *strictDoQServer) handleStream(stream *quic.Stream) {
	defer stream.Close()

	// Drain until the client closes the send side. This is the behaviour
	// that triggered the bug: if the client never sends STREAM FIN, this
	// read blocks until the stream's deadline fires.
	body, err := io.ReadAll(stream)
	if err != nil {
		return
	}
	if len(body) < 2 {
		return
	}
	msgLen := uint16(body[0])<<8 | uint16(body[1])
	if int(msgLen) != len(body)-2 {
		return
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(body[2:]); err != nil {
		return
	}

	response := new(dns.Msg)
	response.SetReply(msg)
	response.Authoritative = true
	if len(msg.Question) > 0 && msg.Question[0].Qtype == dns.TypeA {
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   msg.Question[0].Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    300,
			},
			A: net.ParseIP("192.0.2.1"),
		})
	}

	respBytes, err := response.Pack()
	if err != nil {
		return
	}
	respLen := uint16(len(respBytes))
	if _, err := stream.Write([]byte{byte(respLen >> 8), byte(respLen & 0xFF)}); err != nil {
		return
	}
	if _, err := stream.Write(respBytes); err != nil {
		return
	}
}

func newStrictDoQUpstream(t *testing.T, cert *x509.Certificate, addr string, useBootstrap bool) *UpstreamConfig {
	t.Helper()

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split host/port %q: %v", addr, err)
	}

	uc := &UpstreamConfig{
		Name:     "doq-strict",
		Type:     ResolverTypeDOQ,
		Endpoint: addr,
		Domain:   host,
		Timeout:  3000,
	}
	if useBootstrap {
		uc.BootstrapIP = host
	}
	uc.SetCertPool(pool)
	return uc
}

// TestDoQResolve_StrictServerWaitsForFIN exercises the RFC 9250 client-FIN
// requirement. With the bug present, the server's io.ReadAll blocks until
// the stream deadline expires and the client sees a timeout, so a successful
// resolve here proves that the client now sends STREAM FIN before reading.
func TestDoQResolve_StrictServerWaitsForFIN(t *testing.T) {
	t.Parallel()

	server := newStrictDoQServer(t)
	uc := newStrictDoQUpstream(t, server.cert, server.addr, true)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	host, _, _ := net.SplitHostPort(server.addr)
	pool := newDOQConnPool(uc, []string{host})
	t.Cleanup(pool.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true

	answer, err := pool.Resolve(ctx, msg)
	if err != nil {
		t.Fatalf("Resolve failed against strict DoQ server: %v", err)
	}
	if answer == nil || len(answer.Answer) == 0 {
		t.Fatalf("Resolve returned no answer records: %+v", answer)
	}
	a, ok := answer.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.ParseIP("192.0.2.1")) {
		t.Fatalf("unexpected answer: %+v", answer.Answer[0])
	}
}

// TestDoQResolve_ParallelDialPathStrictFIN exercises the parallel-dial path
// (no BootstrapIP) against the same FIN-strict server, so that both the
// single-dial branch and the parallel-dial branch are covered.
func TestDoQResolve_ParallelDialPathStrictFIN(t *testing.T) {
	t.Parallel()

	server := newStrictDoQServer(t)
	uc := newStrictDoQUpstream(t, server.cert, server.addr, false)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	host, _, _ := net.SplitHostPort(server.addr)
	pool := newDOQConnPool(uc, []string{host})
	t.Cleanup(pool.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true

	answer, err := pool.Resolve(ctx, msg)
	if err != nil {
		t.Fatalf("Resolve (parallel-dial path) failed against strict DoQ server: %v", err)
	}
	if answer == nil || len(answer.Answer) == 0 {
		t.Fatalf("Resolve (parallel-dial path) returned no answer records: %+v", answer)
	}
}

// TestDoQPool_ChurnDoesNotGrowFDs exercises the reconnect-churn scenario
// described in github.com/Control-D-Inc/ctrld/issues/309: repeated dials
// against a server that closes existing connections must not grow the process
// FD count, because the pool now shares one UDP socket via quic.Transport instead
// of allocating one per dial. Linux-only because /proc/self/fd is the cheapest
// portable proxy for "what's still open."
func TestDoQPool_ChurnDoesNotGrowFDs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("FD accounting via /proc/self/fd is linux-only")
	}
	t.Parallel()

	server := newStrictDoQServer(t)
	uc := newStrictDoQUpstream(t, server.cert, server.addr, true)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	host, _, _ := net.SplitHostPort(server.addr)
	pool := newDOQConnPool(uc, []string{host})
	t.Cleanup(pool.CloseIdleConnections)

	makeQuery := func(i int) *dns.Msg {
		msg := new(dns.Msg)
		// Vary the question so any caching layer cannot short-circuit.
		msg.SetQuestion(dns.Fqdn(strings.Repeat("a", 1+i%8)+".example.com"), dns.TypeA)
		msg.RecursionDesired = true
		return msg
	}

	// Warm the pool so the steady-state transport and at least one
	// connection are open. Without this, the first resolve in the measured
	// loop would inflate the baseline.
	if _, err := pool.Resolve(ctx, makeQuery(0)); err != nil {
		t.Fatalf("warm-up Resolve failed: %v", err)
	}

	baseline := countOpenFDs(t)

	// Force reconnect churn by closing the connection between each query.
	// Without the fix this would leak one UDP socket per round; with the
	// fix the pool's shared transport keeps a single socket open.
	const rounds = 20
	for i := 1; i <= rounds; i++ {
		// Drain any pooled connection so the next Resolve has to redial.
		drainPooledConns(pool)

		if _, err := pool.Resolve(ctx, makeQuery(i)); err != nil {
			t.Fatalf("Resolve in churn loop iteration %d failed: %v", i, err)
		}
	}

	// Give quic-go a moment to drop any background goroutines that hold
	// references to closed sockets.
	time.Sleep(200 * time.Millisecond)

	after := countOpenFDs(t)

	// Allow a small slack for transient FDs (goroutine wake-ups, qlog,
	// etc.) but reject anything that scales with the number of rounds.
	const slack = 5
	if after > baseline+slack {
		t.Fatalf("FD count grew under DoQ churn: baseline=%d after=%d rounds=%d (slack=%d)", baseline, after, rounds, slack)
	}
}

// drainPooledConns closes the pool's shared connection so the next Resolve
// is forced to dial a fresh one. It does not close the pool's transport.
func drainPooledConns(p *doqConnPool) {
	p.connMu.Lock()
	conn := p.conn
	p.conn = nil
	p.connMu.Unlock()
	if conn != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(quic.NoError), "")
	}
}

// pooledConns reports whether the pool holds a shared connection.
func pooledConns(p *doqConnPool) int {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.conn == nil {
		return 0
	}
	return 1
}

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

// TestDoQResolve_OversizedResponse_Rejected locks in the fix for
// github.com/Control-D-Inc/ctrld/issues/312 on the DoQ transport: a
// malicious upstream that writes a response larger than the DNS protocol
// allows must be rejected with an explicit size error, not buffered
// without bound into ctrld memory.
func TestDoQResolve_OversizedResponse_Rejected(t *testing.T) {
	t.Parallel()

	// doqMaxResponseSize is 2 + dns.MaxMsgSize. Send something well past
	// that. 256 KiB is enough to exceed the cap while keeping the test
	// fast on loopback.
	response := make([]byte, 256*1024)
	// A well-formed length prefix isn't required: the size cap should
	// fire before any framing check runs. Use a non-zero prefix so the
	// test also documents that the order of validation is "size first,
	// framing later."
	response[0] = 0xFF
	response[1] = 0xFF

	server := newMalformedDoQServer(t, response)
	uc := newMalformedDoQUpstream(t, server.cert, server.addr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool := newDOQConnPool(uc, []string{"127.0.0.1"})
	t.Cleanup(pool.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true

	answer, err := pool.Resolve(ctx, msg)
	if err == nil {
		t.Fatalf("Resolve unexpectedly succeeded for oversized response; answer=%v", answer)
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error %q does not surface the size cap", err)
	}
	if answer != nil {
		t.Fatalf("Resolve returned non-nil answer alongside error: %v", answer)
	}
}

// frameDoQResponse packs msg and prepends the RFC 9250 2-octet length prefix,
// producing the exact bytes a DoQ server writes on the wire.
func frameDoQResponse(t *testing.T, msg *dns.Msg) []byte {
	t.Helper()
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack response: %v", err)
	}
	n := uint16(len(b))
	return append([]byte{byte(n >> 8), byte(n & 0xFF)}, b...)
}

// TestDoQResolve_PreservesRcode locks in the fix for
// github.com/Control-D-Inc/ctrld/issues/322: the DoQ resolver must not rewrite
// an upstream response with SetReply, which would clobber a SERVFAIL into
// NOERROR and hide the failure from the proxy's failover logic. The upstream
// RCODE must survive; only the transaction ID is restored for the client.
func TestDoQResolve_PreservesRcode(t *testing.T) {
	t.Parallel()

	// RFC 9250 puts the DNS Message ID at 0 on the wire.
	resp := new(dns.Msg)
	resp.SetQuestion("example.com.", dns.TypeA)
	resp.Response = true
	resp.Id = 0
	resp.Rcode = dns.RcodeServerFailure

	server := newMalformedDoQServer(t, frameDoQResponse(t, resp))
	uc := newMalformedDoQUpstream(t, server.cert, server.addr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool := newDOQConnPool(uc, []string{"127.0.0.1"})
	t.Cleanup(pool.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true

	answer, err := pool.Resolve(ctx, msg)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("upstream SERVFAIL was rewritten to %s; failover would be bypassed",
			dns.RcodeToString[answer.Rcode])
	}
	if answer.Id != msg.Id {
		t.Fatalf("transaction ID not restored: got %d, want %d", answer.Id, msg.Id)
	}
}

// TestDoQResolve_PreservesWrongQuestion locks in the fix for
// github.com/Control-D-Inc/ctrld/issues/322: when an upstream answers a
// different name than asked, the resolver must preserve the upstream's
// question rather than rewriting it to the request's question (as SetReply
// did). Rewriting would hide the mismatch and let wrong-domain records poison
// the shared cache.
func TestDoQResolve_PreservesWrongQuestion(t *testing.T) {
	t.Parallel()

	resp := new(dns.Msg)
	resp.SetQuestion("attacker.example.", dns.TypeA)
	resp.Response = true
	resp.Id = 0
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{
			Name:   "attacker.example.",
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		A: net.ParseIP("192.0.2.1"),
	})

	server := newMalformedDoQServer(t, frameDoQResponse(t, resp))
	uc := newMalformedDoQUpstream(t, server.cert, server.addr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool := newDOQConnPool(uc, []string{"127.0.0.1"})
	t.Cleanup(pool.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion("victim.example.", dns.TypeA)
	msg.RecursionDesired = true

	answer, err := pool.Resolve(ctx, msg)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(answer.Question) == 0 || !strings.EqualFold(answer.Question[0].Name, "attacker.example.") {
		t.Fatalf("upstream question was rewritten; got %v, want the upstream's attacker.example.",
			answer.Question)
	}
	if answer.Id != msg.Id {
		t.Fatalf("transaction ID not restored: got %d, want %d", answer.Id, msg.Id)
	}
}

// TestDoQWarmUp_HandshakeReusedByFirstQuery checks that warmUp completes a
// handshake ahead of the first query and leaves that connection in the pool,
// so the first query opens no new connection. ctrld runs this before it takes
// over the DNS of the host; see prog.waitUpstreamWarmUp.
func TestDoQWarmUp_HandshakeReusedByFirstQuery(t *testing.T) {
	t.Parallel()

	testCert := generateTestCertificate(t)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{testCert.tlsCert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS12,
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, nil)
	if err != nil {
		t.Fatalf("failed to create QUIC listener: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := &strictDoQServer{listener: listener, cert: testCert.cert, addr: listener.Addr().String()}
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			accepted.Add(1)
			go server.handleConn(conn)
		}
	}()

	uc := newStrictDoQUpstream(t, server.cert, server.addr, true)
	host, _, _ := net.SplitHostPort(server.addr)
	pool := newDOQConnPool(uc, []string{host})
	t.Cleanup(pool.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pool.warmUp(ctx); err != nil {
		t.Fatalf("warmUp failed: %v", err)
	}
	// The server counts a connection when Accept returns, which can be just
	// after the client finished its side of the handshake.
	waitAccepted := func(want int32) int32 {
		deadline := time.Now().Add(2 * time.Second)
		for accepted.Load() < want && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		return accepted.Load()
	}
	if got := waitAccepted(1); got != 1 {
		t.Fatalf("warmUp opened %d connections, want 1", got)
	}
	if got := pooledConns(pool); got != 1 {
		t.Fatalf("pool holds %d connections after warmUp, want 1", got)
	}

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	if _, err := pool.Resolve(ctx, msg); err != nil {
		t.Fatalf("Resolve after warmUp failed: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Fatalf("first query opened a new connection (%d total), want it to reuse the warmed one", got)
	}
}

// TestDoQWarmUp_HandshakeFailure checks that a handshake the client rejects
// is reported and leaves nothing in the pool.
func TestDoQWarmUp_HandshakeFailure(t *testing.T) {
	t.Parallel()

	server := newStrictDoQServer(t)
	other := generateTestCertificate(t)
	uc := newStrictDoQUpstream(t, other.cert, server.addr, true)
	host, _, _ := net.SplitHostPort(server.addr)
	pool := newDOQConnPool(uc, []string{host})
	t.Cleanup(pool.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pool.warmUp(ctx); err == nil {
		t.Fatal("warmUp succeeded against a server with an untrusted certificate")
	}
	if got := pooledConns(pool); got != 0 {
		t.Fatalf("pool holds %d connections after a failed warmUp, want 0", got)
	}
}

// countingDoQServer is a FIN-strict DoQ server that counts the connections it
// accepts. Queries for names in slow are answered only after slowDelay, and
// streamDelay delays every answer, so tests can hold streams open.
type countingDoQServer struct {
	*strictDoQServer
	accepted    atomic.Int32
	slowDelay   time.Duration
	streamDelay time.Duration
	slow        map[string]bool
	mu          sync.Mutex
	conns       []*quic.Conn
}

func newCountingDoQServer(t *testing.T, conf *quic.Config, slow map[string]bool, slowDelay, streamDelay time.Duration) *countingDoQServer {
	t.Helper()
	return newCountingDoQServerWithCert(t, generateTestCertificate(t), conf, slow, slowDelay, streamDelay)
}

// newCountingDoQServerWithCert is newCountingDoQServer with a given
// certificate, so a second server can stand in for a restarted first one.
func newCountingDoQServerWithCert(t *testing.T, testCert *testCertificate, conf *quic.Config, slow map[string]bool, slowDelay, streamDelay time.Duration) *countingDoQServer {
	t.Helper()
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{testCert.tlsCert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS12,
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, conf)
	if err != nil {
		t.Fatalf("failed to create QUIC listener: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	s := &countingDoQServer{
		strictDoQServer: &strictDoQServer{listener: listener, cert: testCert.cert, addr: listener.Addr().String()},
		slow:            slow,
		slowDelay:       slowDelay,
		streamDelay:     streamDelay,
	}
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			s.accepted.Add(1)
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go s.handle(stream)
				}
			}()
		}
	}()
	return s
}

func (s *countingDoQServer) handle(stream *quic.Stream) {
	body, err := io.ReadAll(stream)
	if err != nil || len(body) < 2 {
		stream.CancelWrite(0)
		return
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(body[2:]); err != nil || len(msg.Question) == 0 {
		stream.CancelWrite(0)
		return
	}
	delay := s.streamDelay
	if s.slow[msg.Question[0].Name] {
		delay = s.slowDelay
	}
	time.Sleep(delay)
	defer stream.Close()
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Id = 0
	b, err := resp.Pack()
	if err != nil {
		return
	}
	n := uint16(len(b))
	_, _ = stream.Write(append([]byte{byte(n >> 8), byte(n & 0xFF)}, b...))
}

// closeAll closes every connection the server accepted, as a server restart
// or idle timeout would.
func (s *countingDoQServer) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.CloseWithError(0, "")
	}
	s.conns = nil
}

func newCountingDoQPool(t *testing.T, s *countingDoQServer, timeoutMs int) *doqConnPool {
	t.Helper()
	uc := newStrictDoQUpstream(t, s.cert, s.addr, true)
	uc.Timeout = timeoutMs
	host, _, _ := net.SplitHostPort(s.addr)
	pool := newDOQConnPool(uc, []string{host})
	t.Cleanup(pool.CloseIdleConnections)
	return pool
}

// resolveConcurrently runs n queries at once, each with its own timeout, and
// returns their errors.
func resolveConcurrently(pool *doqConnPool, n int, name func(i int) string, timeout time.Duration) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			msg := new(dns.Msg)
			msg.SetQuestion(name(i), dns.TypeA)
			_, errs[i] = pool.Resolve(ctx, msg)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func queryName(i int) string { return dns.Fqdn(strings.Repeat("a", 1+i%20) + ".example.com") }

// TestDoQPool_ConcurrentQueriesShareOneConnection checks that concurrent
// queries run as streams on one QUIC connection: a cold burst dials once, and
// further bursts open no connection at all.
func TestDoQPool_ConcurrentQueriesShareOneConnection(t *testing.T) {
	t.Parallel()

	// The delay keeps every stream of a burst open at the same time.
	server := newCountingDoQServer(t, nil, nil, 0, 50*time.Millisecond)
	pool := newCountingDoQPool(t, server, 3000)

	for burst := range 3 {
		for i, err := range resolveConcurrently(pool, 20, queryName, 5*time.Second) {
			if err != nil {
				t.Fatalf("burst %d query %d: %v", burst, i, err)
			}
		}
		if got := server.accepted.Load(); got != 1 {
			t.Fatalf("after burst %d the server accepted %d connections, want 1", burst, got)
		}
	}
}

// TestDoQPool_ClosedConnectionReplacedOnce checks that when the shared
// connection is closed, a burst of queries dials one replacement, not one
// each.
func TestDoQPool_ClosedConnectionReplacedOnce(t *testing.T) {
	t.Parallel()

	server := newCountingDoQServer(t, nil, nil, 0, 0)
	pool := newCountingDoQPool(t, server, 3000)

	if errs := resolveConcurrently(pool, 1, queryName, 5*time.Second); errs[0] != nil {
		t.Fatalf("first query: %v", errs[0])
	}
	server.closeAll()
	// Wait until the client has seen the close, so the burst below starts
	// from a dead connection rather than racing the CONNECTION_CLOSE frame.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pool.connMu.Lock()
		dead := pool.conn != nil && pool.conn.Context().Err() != nil
		pool.connMu.Unlock()
		if dead {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	for i, err := range resolveConcurrently(pool, 20, queryName, 5*time.Second) {
		if err != nil {
			t.Fatalf("query %d after the close: %v", i, err)
		}
	}
	if got := server.accepted.Load(); got != 2 {
		t.Fatalf("server accepted %d connections, want 2 (the first and one replacement)", got)
	}
}

// TestDoQPool_SlowQueryKeepsSharedConnection checks that a query that hits
// its own timeout fails alone: the other queries on the shared connection get
// their answers, and the next queries still use the same connection.
func TestDoQPool_SlowQueryKeepsSharedConnection(t *testing.T) {
	t.Parallel()

	slowName := "slow.example.com."
	server := newCountingDoQServer(t, nil, map[string]bool{slowName: true}, 3*time.Second, 100*time.Millisecond)
	pool := newCountingDoQPool(t, server, 500)

	name := func(i int) string {
		if i == 0 {
			return slowName
		}
		return queryName(i)
	}
	errs := resolveConcurrently(pool, 10, name, 500*time.Millisecond)
	if errs[0] == nil {
		t.Fatal("slow query succeeded, want its own timeout")
	}
	for i, err := range errs[1:] {
		if err != nil {
			t.Fatalf("query %d sharing the connection with the slow one failed: %v", i+1, err)
		}
	}

	for i, err := range resolveConcurrently(pool, 10, queryName, 2*time.Second) {
		if err != nil {
			t.Fatalf("query %d after the slow one: %v", i, err)
		}
	}
	if got := server.accepted.Load(); got != 1 {
		t.Fatalf("server accepted %d connections, want 1: the slow query closed the shared connection", got)
	}
}

// TestDoQPool_StreamLimitWaitsForCredit checks that queries beyond the
// server's MAX_STREAMS limit wait for stream credit on the shared connection
// instead of failing or dialing more connections.
func TestDoQPool_StreamLimitWaitsForCredit(t *testing.T) {
	t.Parallel()

	server := newCountingDoQServer(t, &quic.Config{MaxIncomingStreams: 2}, nil, 0, 50*time.Millisecond)
	pool := newCountingDoQPool(t, server, 3000)

	for i, err := range resolveConcurrently(pool, 12, queryName, 5*time.Second) {
		if err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if got := server.accepted.Load(); got != 1 {
		t.Fatalf("server accepted %d connections, want 1", got)
	}
}

// TestDoQPool_StreamLimitHonoursDeadline checks that a query waiting for
// stream credit gives up at its own deadline rather than hanging.
func TestDoQPool_StreamLimitHonoursDeadline(t *testing.T) {
	t.Parallel()

	slow := map[string]bool{}
	for i := range 2 {
		slow[queryName(i)] = true
	}
	server := newCountingDoQServer(t, &quic.Config{MaxIncomingStreams: 2}, slow, 3*time.Second, 0)
	pool := newCountingDoQPool(t, server, 3000)

	// Hold both streams the server allows.
	held := make(chan []error, 1)
	go func() { held <- resolveConcurrently(pool, 2, queryName, 4*time.Second) }()
	deadline := time.Now().Add(2 * time.Second)
	for server.accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion("waiting.example.com.", dns.TypeA)
	start := time.Now()
	if _, err := pool.Resolve(ctx, msg); err == nil {
		t.Fatal("query without stream credit succeeded, want its deadline")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("query without stream credit took %v, want it to stop at its 300ms deadline", elapsed)
	}
	for i, err := range <-held {
		if err != nil {
			t.Fatalf("held query %d: %v", i, err)
		}
	}
	if got := server.accepted.Load(); got != 1 {
		t.Fatalf("server accepted %d connections, want 1", got)
	}
}

// udpRelay forwards UDP datagrams between one client and a backend that can
// be swapped, or dropped entirely. Dropping models a peer that went away
// without a word (a restart that lost its connection state, a path that went
// dark); swapping the backend models the restarted server coming back.
type udpRelay struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	client  *net.UDPAddr
	backend *net.UDPConn
	drop    bool
}

func newUDPRelay(t *testing.T, backend string) *udpRelay {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	r := &udpRelay{conn: conn}
	t.Cleanup(func() {
		_ = conn.Close()
		r.mu.Lock()
		if r.backend != nil {
			_ = r.backend.Close()
		}
		r.mu.Unlock()
	})
	r.setBackend(t, backend)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.client = from
			b, drop := r.backend, r.drop
			r.mu.Unlock()
			if !drop {
				_, _ = b.Write(buf[:n])
			}
		}
	}()
	return r
}

// setBackend sends further datagrams to addr, from a new source port, so the
// backend sees the client as a stranger, as a restarted server would.
func (r *udpRelay) setBackend(t *testing.T, addr string) {
	t.Helper()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatalf("relay backend %q: %v", addr, err)
	}
	b, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatalf("relay dial %q: %v", addr, err)
	}
	r.mu.Lock()
	old := r.backend
	r.backend = b
	r.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			client, drop := r.client, r.drop
			r.mu.Unlock()
			if client != nil && !drop {
				_, _ = r.conn.WriteToUDP(buf[:n], client)
			}
		}
	}()
}

func (r *udpRelay) setDrop(drop bool) {
	r.mu.Lock()
	r.drop = drop
	r.mu.Unlock()
}

// TestDoQPool_SilentPeerConnectionRetired checks that the shared connection is
// replaced after its peer goes away without closing it: the queries in flight
// time out, and the next queries dial a new connection instead of timing out
// on the dead one until QUIC's idle timeout (#797).
//
// Not parallel: its relay and second server hold sockets that would count
// against TestDoQPool_ChurnDoesNotGrowFDs's FD baseline.
func TestDoQPool_SilentPeerConnectionRetired(t *testing.T) {
	cert := generateTestCertificate(t)
	first := newCountingDoQServerWithCert(t, cert, nil, nil, 0, 0)
	relay := newUDPRelay(t, first.addr)
	pool := newCountingDoQPool(t, &countingDoQServer{strictDoQServer: &strictDoQServer{cert: cert.cert, addr: relay.conn.LocalAddr().String()}}, 500)

	if errs := resolveConcurrently(pool, 5, queryName, 2*time.Second); errs[0] != nil {
		t.Fatalf("query before the restart: %v", errs[0])
	}

	// The server goes away without a word, then comes back with no memory of
	// the connection. Packets for the old connection get no answer at all.
	relay.setDrop(true)
	second := newCountingDoQServerWithCert(t, cert, nil, nil, 0, 0)
	relay.setBackend(t, second.addr)
	for i, err := range resolveConcurrently(pool, 5, queryName, 500*time.Millisecond) {
		if err == nil {
			t.Fatalf("query %d in flight while the server was gone succeeded", i)
		}
	}
	relay.setDrop(false)

	for i, err := range resolveConcurrently(pool, 10, queryName, 2*time.Second) {
		if err != nil {
			t.Fatalf("query %d after the server came back: %v; the dead shared connection was kept", i, err)
		}
	}
	if got := second.accepted.Load(); got != 1 {
		t.Fatalf("restarted server accepted %d connections, want 1", got)
	}
}
