package swiish

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/avivklas/amp"
	"github.com/quic-go/quic-go"
	"github.com/swii-sh/swii.sh-proto/pb"
	"google.golang.org/protobuf/proto"
)

// ProofConn wraps an accepted SDK stream after stripping and verifying its
// StreamAuthorizationProof header.
type ProofConn struct {
	net.Conn
	reader io.Reader
	proof  *pb.StreamAuthorizationProof
}

func (c *ProofConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *ProofConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// Proof returns the verified StreamAuthorizationProof attached to this stream, if present.
func (c *ProofConn) Proof() *pb.StreamAuthorizationProof {
	return c.proof
}

type dialOptions struct {
	Addr            string
	NetworkID       string
	AuthToken       string
	TokenProvider   TokenProvider
	InvalidateToken func()
	Cert            *tls.Certificate
	TLSConfig                  *tls.Config
	RootCAs                    *x509.CertPool
	ProofRootCAs               *x509.CertPool
	AllowInsecureLegacyStreams bool
	Scheme                     string
	Name                       string
	OIDC                       *OIDCConfig
	PortalTLS                  *PortalTLSConfig
}

type quicStreamConn struct {
	conn   *quic.Conn
	stream *quic.Stream
	close  func() error
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
func (c *quicStreamConn) Read(p []byte) (int, error) {
	n, err := c.stream.Read(p)
	if err != nil {
		var streamErr *quic.StreamError
		if errors.As(err, &streamErr) && streamErr.ErrorCode == 0 {
			err = io.EOF
		}
	}
	return n, err
}
func (c *quicStreamConn) Write(p []byte) (int, error) {
	n, err := c.stream.Write(p)
	if err != nil {
		var streamErr *quic.StreamError
		if errors.As(err, &streamErr) && streamErr.ErrorCode == 0 {
			err = io.EOF
		}
	}
	return n, err
}
func (c *quicStreamConn) Close() error { return c.close() }
func (c *quicStreamConn) CloseWrite() error {
	if c.stream != nil {
		return c.stream.Close()
	}
	return c.Close()
}
func (c *quicStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *quicStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *quicStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

func dialQuic(ctx context.Context, logger *slog.Logger, opts dialOptions) (net.Listener, error) {
	logger = logger.With("upstream", "quic", "addr", opts.Addr)

	udpAddr, err := net.ResolveUDPAddr("udp", opts.Addr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse address: %w", err)
	}

	tlsConf := opts.TLSConfig
	if tlsConf == nil {
		tlsConf = &tls.Config{
			RootCAs:    opts.RootCAs,
			MinVersion: tls.VersionTLS13,
		}
	}

	done := make(chan struct{})
	ln := &connQueue{
		addr: udpAddr,
		tunQ: make(chan net.Conn),
		done: done,
	}

	backoff := 100 * time.Millisecond
	const maxBackoff = 2 * time.Second

	go func() {
		hadErr := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-ln.done:
				return
			default:
			}

			if hadErr {
				sleep := jitterDuration(backoff, 100*time.Millisecond)
				logger.Warn("waiting after error", "sleep", sleep)
				timer := time.NewTimer(sleep)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-ln.done:
					timer.Stop()
					return
				case <-timer.C:
				}
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}

			connOpts := opts
			if opts.TokenProvider != nil {
				tok, tokErr := opts.TokenProvider(ctx)
				if tokErr != nil {
					hadErr = true
					logger.Error("failed to acquire auth token", "err", tokErr)
					continue
				}
				connOpts.AuthToken = strings.TrimSpace(tok)
			}

			qConn, err := quic.DialAddr(ctx, connOpts.Addr, tlsConf, &quic.Config{
				MaxIncomingStreams:   10_000,
				KeepAlivePeriod:      15 * time.Second,
				HandshakeIdleTimeout: 20 * time.Second,
				MaxIdleTimeout:       time.Minute,
				EnableDatagrams:      true,
			})
			if err != nil {
				hadErr = true
				logger.Error("failed to establish upstream quic connection", "err", err)
				continue
			}

			ctrlStream, err := qConn.OpenStreamSync(ctx)
			if err != nil {
				hadErr = true
				_ = qConn.CloseWithError(1, err.Error())
				logger.Error("failed to open control stream", "err", err)
				continue
			}

			ctrlConn := &quicStreamConn{
				conn:   qConn,
				stream: ctrlStream,
				close: func() error {
					_ = ctrlStream.Close()
					return qConn.CloseWithError(0, "dialer: closed")
				},
			}

			ampStream := amp.StreamServer(ctrlConn)
			if err := sendHelloAndSub(ampStream, connOpts); err != nil {
				hadErr = true
				if opts.InvalidateToken != nil {
					opts.InvalidateToken()
				}
				logger.Error("failed to handshake upstream quic connection", "err", err)
				_ = ctrlConn.Close()
				continue
			}

			hadErr = false
			backoff = 100 * time.Millisecond
			logger.Info("upstream connection established")

			if err := handleStreams(ctx, qConn, ln, connOpts, logger); err != nil && ctx.Err() == nil {
				hadErr = true
				if opts.InvalidateToken != nil {
					opts.InvalidateToken()
				}
				logger.Warn("upstream connection lost", "err", err)
			}

			_ = ctrlConn.Close()
		}
	}()

	return ln, nil
}

func sendHelloAndSub(stream *amp.Stream, opts dialOptions) error {
	hello := &pb.Hello{
		NetworkId: opts.NetworkID,
	}
	switch {
	case opts.Cert != nil:
		raw := opts.Cert.Leaf
		if raw == nil {
			parsed, err := x509.ParseCertificate(opts.Cert.Certificate[0])
			if err != nil {
				return fmt.Errorf("failed to parse cert leaf: %w", err)
			}
			raw = parsed
		}
		hello.Auth = &pb.Hello_Cert{
			Cert: &pb.Certificate{Raw: raw.Raw},
		}
	case opts.AuthToken != "":
		hello.Auth = &pb.Hello_Token{
			Token: &pb.Token{Value: opts.AuthToken},
		}
	default:
		return errors.New("handshake requires either a certificate or a token")
	}

	if err := writeProtoMessage(stream, &pb.Message{Action: &pb.Message_Hello{Hello: hello}}); err != nil {
		return err
	}

	sub := &pb.Sub{
		Name:   opts.Name,
		Scheme: opts.Scheme,
	}
	if opts.OIDC != nil {
		sub.Oidc = opts.OIDC.ToProto()
		if opts.OIDC.IDP != "" {
			sub.Meta = map[string]string{"oidc.idp": opts.OIDC.IDP}
		}
	}
	if opts.PortalTLS != nil {
		sub.Tls = &pb.TLSConfig{
			Enabled: opts.PortalTLS.Enabled,
			Sni:     opts.PortalTLS.SNI,
		}
	}

	return writeProtoMessage(stream, &pb.Message{Action: &pb.Message_Sub{Sub: sub}})
}

func writeProtoMessage(stream *amp.Stream, msg *pb.Message) error {
	b, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	var frame amp.Frame
	frame.SetData(b)
	return stream.Write(&frame)
}

func handleStreams(ctx context.Context, qConn *quic.Conn, ln *connQueue, opts dialOptions, logger *slog.Logger) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ln.done:
			return io.EOF
		default:
		}

		qStream, err := qConn.AcceptStream(ctx)
		if err != nil {
			return err
		}

		s := &quicStreamConn{
			conn:   qConn,
			stream: qStream,
			close: func() error {
				qStream.CancelRead(0)
				return qStream.Close()
			},
		}

		go func(s net.Conn) {
			_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(s)
			first, err := br.Peek(1)
			if err != nil {
				_ = s.Close()
				return
			}

			var proof *pb.StreamAuthorizationProof
			if first[0] == 0x00 {
				var lenBuf [4]byte
				if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
					_ = s.Close()
					return
				}
				length := binary.BigEndian.Uint32(lenBuf[:])
				if length == 0 || length > 65536 {
					logger.Error("invalid stream proof length", "len", length)
					_ = s.Close()
					return
				}
				payload := make([]byte, length)
				if _, err := io.ReadFull(br, payload); err != nil {
					_ = s.Close()
					return
				}
				_ = s.SetReadDeadline(time.Time{})
				if len(payload) == 0 || payload[0] != 0x00 {
					logger.Error("invalid stream proof magic byte")
					_ = s.Close()
					return
				}
				p := &pb.StreamAuthorizationProof{}
				if err := proto.Unmarshal(payload[1:], p); err != nil {
					logger.Error("failed to unmarshal stream proof", "err", err)
					_ = s.Close()
					return
				}
				if err := verifyStreamProof(p, opts); err != nil {
					logger.Error("stream proof verification failed", "err", err)
					_ = s.Close()
					return
				}
				proof = p
			} else {
				_ = s.SetReadDeadline(time.Time{})
				if !opts.AllowInsecureLegacyStreams || opts.ProofRootCAs != nil || opts.AuthToken != "" {
					logger.Error("rejected unauthenticated legacy stream")
					_ = s.Close()
					return
				}
			}

			wrapped := &ProofConn{Conn: s, reader: br, proof: proof}
			select {
			case ln.tunQ <- wrapped:
			case <-ctx.Done():
				_ = wrapped.Close()
			case <-ln.done:
				_ = wrapped.Close()
			}
		}(s)
	}
}

func verifyStreamProof(proof *pb.StreamAuthorizationProof, opts dialOptions) error {
	if proof == nil {
		return errors.New("stream proof is nil")
	}
	if proof.ExpiresAt <= 0 || time.Now().Unix() > proof.ExpiresAt {
		return fmt.Errorf("stream proof expired (expires=%d, now=%d)", proof.ExpiresAt, time.Now().Unix())
	}
	if len(proof.Hops) == 0 {
		return errors.New("stream proof has no hops")
	}
	var err error
	hasCert := len(proof.Hops[0].Cert) > 0
	if hasCert && opts.ProofRootCAs != nil {
		err = VerifyProofAsymmetric(proof, opts.ProofRootCAs)
	} else if !hasCert && opts.AuthToken != "" {
		err = VerifyProofHMAC(proof, opts.AuthToken)
	} else if opts.ProofRootCAs != nil {
		err = VerifyProofAsymmetric(proof, opts.ProofRootCAs)
	} else if opts.AuthToken != "" {
		err = VerifyProofHMAC(proof, opts.AuthToken)
	} else {
		return errors.New("stream proof verification failed: no ProofRootCAs or AuthToken configured")
	}
	if err != nil {
		return err
	}
	expectedPortal := ""
	if opts.Scheme != "" && opts.Name != "" {
		expectedPortal = opts.Scheme + "://" + opts.Name
	}
	if tpErr := VerifyTargetPortal(proof, expectedPortal); tpErr != nil {
		if opts.PortalTLS != nil && opts.PortalTLS.SNI != "" && opts.Scheme != "" {
			if sniErr := VerifyTargetPortal(proof, opts.Scheme+"://"+opts.PortalTLS.SNI); sniErr == nil {
				return nil
			}
		}
		return tpErr
	}
	return nil
}

func jitterDuration(base, jitter time.Duration) time.Duration {
	if jitter <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(jitter)))
	if err != nil {
		return base
	}
	return base + time.Duration(n.Int64())
}

type connQueue struct {
	addr      net.Addr
	tunQ      chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (c *connQueue) Accept() (net.Conn, error) {
	select {
	case conn := <-c.tunQ:
		return conn, nil
	case <-c.done:
		return nil, io.EOF
	}
}

func (c *connQueue) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
	})
	return nil
}

func (c *connQueue) Addr() net.Addr {
	return c.addr
}
