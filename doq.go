//go:build !qf

package ctrld

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// doqMaxResponseSize caps the bytes read from a DoQ stream: a 2-byte
// length prefix plus a DNS message bounded by dns.MaxMsgSize. Anything
// larger cannot be a valid response and is rejected before buffering more
// data from the upstream.
const doqMaxResponseSize = 2 + dns.MaxMsgSize

type doqResolver struct {
	uc *UpstreamConfig
}

func (r *doqResolver) Resolve(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if err := validateMsg(msg); err != nil {
		return nil, err
	}

	// Get the appropriate connection pool based on DNS type and IP stack
	dnsTyp := uint16(0)
	if msg != nil && len(msg.Question) > 0 {
		dnsTyp = msg.Question[0].Qtype
	}

	pool := r.uc.doqTransport(dnsTyp)
	if pool == nil {
		return nil, errors.New("DoQ connection pool is not available")
	}

	return pool.Resolve(ctx, msg)
}

// doqConnPool manages the QUIC connection for DoQ queries. All concurrent
// queries to the upstream run as streams on one shared connection, as RFC 9250
// intends, instead of each taking a connection of its own: a burst of queries
// then costs streams, not QUIC/TLS handshakes. The connection is dialed once
// and replaced only when it is closed; concurrent queries that find no usable
// connection wait for the one dial in flight rather than each dialing.
//
// A single quic.Transport (and its UDP socket) is shared by every connection
// the pool dials, so the OS socket lifecycle is tied to the pool rather than to
// each dial. Without this ownership model, a strict DoQ upstream that triggers
// reconnect churn would leak one caller-owned UDP socket per dial; see
// github.com/Control-D-Inc/ctrld/issues/309.
type doqConnPool struct {
	uc         *UpstreamConfig
	addrs      []string
	port       string
	tlsConfig  *tls.Config
	quicConfig *quic.Config

	// connMu guards conn, dial and connClosed.
	connMu sync.Mutex
	// conn is the shared connection, or nil when none has been dialed or the
	// last one was closed.
	conn *quic.Conn
	// dial is the dial in flight, or nil.
	dial *doqDial
	// connClosed is set by CloseIdleConnections; the pool then dials no more.
	connClosed bool

	transportMu   sync.Mutex
	transport     *quic.Transport
	transportConn *net.UDPConn
	transportErr  error
	transportInit bool
	closed        bool
}

// doqDial is one dial of the shared connection. done is closed when it ends;
// conn and err are its result, and are set before done is closed.
type doqDial struct {
	done chan struct{}
	conn *quic.Conn
	err  error
	// callerDone is set when the dial failed because the context of the query
	// that ran it ended. That says nothing about the upstream, so the queries
	// waiting on the dial try again with their own contexts.
	callerDone bool
}

// DoQ application error codes, RFC 9250 section 4.3.
const (
	doqNoError          = quic.ApplicationErrorCode(0x0)
	doqProtocolError    = quic.ApplicationErrorCode(0x2)
	doqRequestCancelled = quic.StreamErrorCode(0x3)
)

var errDoQPoolClosed = errors.New("doq pool closed")

func newDOQConnPool(uc *UpstreamConfig, addrs []string) *doqConnPool {
	_, port, _ := net.SplitHostPort(uc.Endpoint)
	if port == "" {
		port = "853"
	}

	tlsConfig := &tls.Config{
		NextProtos: []string{"doq"},
		RootCAs:    uc.certPool,
		ServerName: uc.Domain,
		MinVersion: tls.VersionTLS12,
	}

	quicConfig := &quic.Config{
		KeepAlivePeriod: 15 * time.Second,
	}

	pool := &doqConnPool{
		uc:         uc,
		addrs:      addrs,
		port:       port,
		tlsConfig:  tlsConfig,
		quicConfig: quicConfig,
	}

	// Use SetFinalizer here because we need to call a method on the pool itself.
	// AddCleanup would require passing the pool as arg (which panics) or capturing
	// it in a closure (which prevents GC). SetFinalizer is appropriate for this case.
	runtime.SetFinalizer(pool, func(p *doqConnPool) {
		p.CloseIdleConnections()
	})

	return pool
}

// Resolve performs a DNS query on the pool's shared QUIC connection.
func (p *doqConnPool) Resolve(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	// Retry logic for transient errors: io.EOF (connection reset),
	// IdleTimeoutError (stale shared connection timed out), and
	// StreamLimitReachedError (stream credit exhausted before server MAX_STREAMS arrived).
	for range 5 {
		answer, err := p.doResolve(ctx, msg)
		if err == io.EOF {
			continue
		}
		var idleErr *quic.IdleTimeoutError
		if errors.As(err, &idleErr) {
			continue
		}
		var streamLimitErr quic.StreamLimitReachedError
		if errors.As(err, &streamLimitErr) {
			continue
		}
		if err != nil {
			return nil, wrapCertificateVerificationError(err)
		}
		return answer, nil
	}
	return nil, &quic.ApplicationError{
		ErrorCode:    quic.ApplicationErrorCode(quic.InternalError),
		ErrorMessage: quic.InternalError.Message(),
	}
}

func (p *doqConnPool) doResolve(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	// Pack the DNS message
	msgBytes, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	// Ensure the context has a deadline before calling OpenStreamSync, which
	// blocks until the server sends a MAX_STREAMS update. Without a deadline the
	// call could block indefinitely when the server never sends the update.
	deadline, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}

	conn, err := p.getConn(ctx)
	if err != nil {
		return nil, err
	}

	// OpenStreamSync blocks until the server's MAX_STREAMS credit arrives,
	// avoiding the StreamLimitReachedError race that OpenStream (non-blocking)
	// triggers when the credit replenishment frame is still in flight.
	// Packets received on the connection so far. A query that times out with
	// none received since is evidence that the peer is gone (see
	// retireIfSilent), not that the resolver is slow.
	rx := conn.ConnectionStats().PacketsReceived

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		p.retireIfSilent(conn, rx, err)
		p.dropIfClosed(conn)
		return nil, err
	}
	_ = stream.SetDeadline(deadline)

	// Other queries share the connection, so a failed or timed-out query
	// cancels only its own stream. The connection is dropped once QUIC itself
	// has closed it (dropIfClosed), or when the query timed out and the peer
	// sent nothing at all meanwhile (retireIfSilent).
	fail := func(err error) (*dns.Msg, error) {
		stream.CancelWrite(doqRequestCancelled)
		stream.CancelRead(doqRequestCancelled)
		p.retireIfSilent(conn, rx, err)
		p.dropIfClosed(conn)
		return nil, err
	}
	// A malformed response is a protocol error, which RFC 9250 section 4.3.3
	// treats as fatal for the connection: close it with DOQ_PROTOCOL_ERROR so
	// the next query dials a new one.
	protocolError := func(err error) (*dns.Msg, error) {
		p.closeConn(conn, doqProtocolError)
		return nil, err
	}

	// Write message length (2 bytes) followed by message
	var msgLen = uint16(len(msgBytes))
	var msgLenBytes = []byte{byte(msgLen >> 8), byte(msgLen & 0xFF)}
	if _, err := stream.Write(msgLenBytes); err != nil {
		return fail(err)
	}

	if _, err := stream.Write(msgBytes); err != nil {
		return fail(err)
	}

	// RFC 9250 section 4.2 requires the client to indicate end-of-request by
	// closing the send side of the stream (STREAM FIN). Servers may defer
	// processing until FIN arrives, so the close must happen before reading.
	// Stream.Close closes only the send direction; the receive direction
	// remains open for the response.
	if err := stream.Close(); err != nil {
		return fail(err)
	}

	// A DoQ response is a 2-byte length prefix followed by a DNS message.
	// The DNS message is bounded by the protocol at dns.MaxMsgSize, so a
	// well-formed response is at most doqMaxResponseSize bytes. Read one
	// byte past that cap to distinguish "at limit" from "over limit" and
	// reject oversized responses before they can drive memory growth from
	// a malicious or compromised upstream.
	buf, err := io.ReadAll(io.LimitReader(stream, doqMaxResponseSize+1))
	if err != nil {
		return fail(err)
	}

	// io.ReadAll hides io.EOF error, so check for empty buffer.
	if len(buf) == 0 {
		return protocolError(io.EOF)
	}

	if len(buf) > doqMaxResponseSize {
		return protocolError(fmt.Errorf("DoQ response exceeds %d-byte maximum", doqMaxResponseSize))
	}

	// RFC 9250: each DoQ DNS message is encoded as a 2-octet length field
	// followed by the DNS message. Reject responses that are shorter than
	// the prefix or whose prefix declares more bytes than were received.
	// Without this guard, buf[2:] would panic when len(buf) < 2.
	if len(buf) < 2 {
		return protocolError(fmt.Errorf("malformed DoQ response: %d byte(s), need >= 2 for length prefix", len(buf)))
	}
	respLen := int(buf[0])<<8 | int(buf[1])
	if 2+respLen > len(buf) {
		return protocolError(fmt.Errorf("malformed DoQ response: length prefix %d exceeds payload %d", respLen, len(buf)-2))
	}

	// Unpack DNS response (skip 2-byte length prefix).
	answer := new(dns.Msg)
	if err := answer.Unpack(buf[2 : 2+respLen]); err != nil {
		return nil, err
	}
	// RFC 9250 section 4.2.1 requires the DNS Message ID to be 0 on the wire,
	// so restore the downstream transaction ID for the client. Do NOT use
	// SetReply here: it rewrites the RCODE to NOERROR and overwrites the
	// Question with the request's, which would mask upstream failures from the
	// failover logic (a SERVFAIL would look like success) and let a
	// wrong-question answer pass validation and poison the cache. Preserve the
	// upstream RCODE, Question, and answer sections untouched so the proxy can
	// evaluate them. See github.com/Control-D-Inc/ctrld/issues/322.
	answer.Id = msg.Id
	return answer, nil
}

// warmUp completes one QUIC handshake and keeps the connection as the pool's
// shared connection. The handshake verifies the server certificate, and on
// Windows that can make the OS fetch certificate data over the network. Doing
// it before ctrld takes over the system DNS keeps those lookups from routing
// back into the handshake that is waiting for them.
func (p *doqConnPool) warmUp(ctx context.Context) error {
	conn, err := p.getConn(ctx)
	if err != nil {
		return err
	}
	select {
	case <-conn.HandshakeComplete():
	case <-ctx.Done():
		// The handshake is still running and queries may share the
		// connection, so it is left to finish or fail on its own.
		return ctx.Err()
	}
	if err := conn.Context().Err(); err != nil {
		p.dropIfClosed(conn)
		return context.Cause(conn.Context())
	}
	return nil
}

// getConn returns the shared QUIC connection, dialing it when there is none or
// the last one was closed. Only one dial runs at a time: queries that arrive
// during it wait for its result.
func (p *doqConnPool) getConn(ctx context.Context) (*quic.Conn, error) {
	for {
		p.connMu.Lock()
		if p.connClosed {
			p.connMu.Unlock()
			return nil, errDoQPoolClosed
		}
		if conn := p.conn; conn != nil {
			if conn.Context().Err() == nil {
				p.connMu.Unlock()
				return conn, nil
			}
			p.conn = nil
			_ = conn.CloseWithError(doqNoError, "")
		}
		if d := p.dial; d != nil {
			p.connMu.Unlock()
			select {
			case <-d.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if d.err == nil {
				// Check the dialed connection again: the pool can have
				// been closed or the connection lost meanwhile.
				continue
			}
			if d.callerDone {
				continue
			}
			return nil, d.err
		}
		d := &doqDial{done: make(chan struct{})}
		p.dial = d
		p.connMu.Unlock()

		_, conn, err := p.dialConn(ctx)

		p.connMu.Lock()
		p.dial = nil
		if err == nil && p.connClosed {
			_ = conn.CloseWithError(doqNoError, "")
			conn, err = nil, errDoQPoolClosed
		}
		if err == nil {
			p.conn = conn
		}
		d.conn, d.err, d.callerDone = conn, err, err != nil && ctx.Err() != nil
		close(d.done)
		p.connMu.Unlock()
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
}

// closeConn closes conn with code and removes it from the pool.
func (p *doqConnPool) closeConn(conn *quic.Conn, code quic.ApplicationErrorCode) {
	p.connMu.Lock()
	if p.conn == conn {
		p.conn = nil
	}
	p.connMu.Unlock()
	_ = conn.CloseWithError(code, "")
}

// dropIfClosed removes conn from the pool when QUIC has closed it, so the next
// query dials a new connection. A connection that is still open is kept: an
// error on one query's stream does not affect the other queries on it.
func (p *doqConnPool) dropIfClosed(conn *quic.Conn) {
	if conn == nil || conn.Context().Err() == nil {
		return
	}
	p.closeConn(conn, doqNoError)
}

// retireIfSilent closes conn when a query on it timed out and the peer sent
// no packet at all since the query started (rxBefore is the received packet
// count then).
//
// A live peer acknowledges the query within a round trip, even when the
// resolver behind it is slow to answer, so that timeout leaves the connection
// to the other queries on it (#759). A peer that restarted or lost the
// connection without telling the client sends nothing back, and QUIC only
// notices at its idle timeout. Until then every query on the shared
// connection waits out its full timeout and fails, burst after burst. Closing
// the connection here makes the next query dial a new one (#797).
func (p *doqConnPool) retireIfSilent(conn *quic.Conn, rxBefore uint64, err error) {
	if conn == nil || conn.Context().Err() != nil || !isTimeoutErr(err) {
		return
	}
	if conn.ConnectionStats().PacketsReceived != rxBefore {
		return
	}
	// Every query of the burst sees the same silence; the first one closes
	// the connection and logs it.
	p.connMu.Lock()
	current := p.conn == conn
	if current {
		p.conn = nil
	}
	p.connMu.Unlock()
	if !current {
		return
	}
	ProxyLogger.Load().Debug().Msgf("DoQ query timed out with no packet from %s since it started; closing the shared connection", conn.RemoteAddr())
	_ = conn.CloseWithError(doqNoError, "")
}

// isTimeoutErr reports whether err is a deadline or a network timeout.
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// dialConn creates a new QUIC connection using parallel dialing like DoH3.
// All connections from the pool multiplex on a single pool-owned UDP socket,
// so reconnect churn cannot grow the host's FD count.
func (p *doqConnPool) dialConn(ctx context.Context) (string, *quic.Conn, error) {
	logger := ProxyLogger.Load()

	tr, err := p.getOrInitTransport()
	if err != nil {
		return "", nil, err
	}

	// If we have a bootstrap IP, use it directly
	if p.uc.BootstrapIP != "" {
		addr := net.JoinHostPort(p.uc.BootstrapIP, p.port)
		Log(ctx, logger.Debug(), "Sending DoQ request to: %s", addr)
		remoteAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return "", nil, err
		}
		conn, err := tr.DialEarly(ctx, remoteAddr, p.tlsConfig, p.quicConfig)
		if err != nil {
			return "", nil, err
		}
		return addr, conn, nil
	}

	// Use parallel dialing like DoH3
	dialAddrs := make([]string, len(p.addrs))
	for i := range p.addrs {
		dialAddrs[i] = net.JoinHostPort(p.addrs[i], p.port)
	}

	pd := &quicParallelDialer{transport: tr}
	conn, err := pd.Dial(ctx, dialAddrs, p.tlsConfig, p.quicConfig)
	if err != nil {
		return "", nil, err
	}

	addr := conn.RemoteAddr().String()
	Log(ctx, logger.Debug(), "Sending DoQ request to: %s", addr)
	return addr, conn, nil
}

// getOrInitTransport returns the pool's shared quic.Transport, initialising it
// on first call. Once the pool has been closed it permanently returns an error
// so that callers cannot resurrect a dead pool.
func (p *doqConnPool) getOrInitTransport() (*quic.Transport, error) {
	p.transportMu.Lock()
	defer p.transportMu.Unlock()
	if p.closed {
		return nil, errDoQPoolClosed
	}
	if p.transportInit {
		return p.transport, p.transportErr
	}
	p.transportInit = true
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		p.transportErr = err
		return nil, err
	}
	p.transportConn = udpConn
	p.transport = &quic.Transport{Conn: udpConn}
	return p.transport, nil
}

// CloseIdleConnections closes the shared connection, the shared
// quic.Transport, and the pool's UDP socket. The pool then dials no more.
// Queries still running on the connection are terminated: without that, the
// OS socket would remain bound to a goroutine that the caller cannot reach to
// clean up.
func (p *doqConnPool) CloseIdleConnections() {
	p.connMu.Lock()
	p.connClosed = true
	conn := p.conn
	p.conn = nil
	p.connMu.Unlock()
	if conn != nil {
		_ = conn.CloseWithError(doqNoError, "")
	}
	p.transportMu.Lock()
	if p.closed {
		p.transportMu.Unlock()
		return
	}
	p.closed = true
	tr := p.transport
	udpConn := p.transportConn
	p.transportMu.Unlock()
	if tr != nil {
		_ = tr.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
}
