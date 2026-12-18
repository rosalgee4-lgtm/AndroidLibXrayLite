package relay

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// naiveOutbound tunnels TCP through HTTP/2 CONNECT, padding the first frames each way as
// NaiveProxy does when both ends send a Padding header. NaiveProxy has no UDP.
type naiveOutbound struct {
	cfg       Config
	transport *http2.Transport
	mu        sync.Mutex
	conn      *http2.ClientConn
}

func newNaive(cfg Config) (outbound, error) {
	if cfg.Password == "" {
		return nil, errors.New("naive: password is required")
	}
	return &naiveOutbound{cfg: cfg, transport: &http2.Transport{ReadIdleTimeout: 30 * time.Second}}, nil
}

func (o *naiveOutbound) clientConn(ctx context.Context) (*http2.ClientConn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn != nil && o.conn.CanTakeNewRequest() {
		return o.conn, nil
	}
	raw, err := dialSecure(ctx, o.cfg, []string{"h2"})
	if err != nil {
		return nil, err
	}
	conn, err := o.transport.NewClientConn(raw)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	o.conn = conn
	return conn, nil
}

func (o *naiveOutbound) DialTCP(ctx context.Context, destination string) (net.Conn, error) {
	cc, err := o.clientConn(ctx)
	if err != nil {
		return nil, err
	}
	reader, writer := io.Pipe()
	// The stream outlives the dial, so it gets its own context; ctx only bounds the wait.
	streamCtx, cancel := context.WithCancel(context.Background())
	request := (&http.Request{
		Method:        http.MethodConnect,
		URL:           &url.URL{Host: destination},
		Host:          destination,
		Header:        http.Header{},
		Body:          reader,
		ContentLength: -1,
	}).WithContext(streamCtx)
	credentials := o.cfg.Username + ":" + o.cfg.Password
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credentials)))
	request.Header.Set(paddingHeaderName, paddingHeaderValue())

	stop := context.AfterFunc(ctx, cancel)
	response, err := cc.RoundTrip(request)
	stop()
	if err != nil {
		cancel()
		_ = writer.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		cancel()
		_ = writer.Close()
		_ = response.Body.Close()
		return nil, fmt.Errorf("naive: CONNECT %s answered %s", destination, response.Status)
	}
	stream := &naiveConn{body: response.Body, pipe: writer, cancel: cancel, reader: response.Body, writer: writer}
	if response.Header.Get(paddingHeaderName) != "" {
		stream.reader = newPaddedReader(response.Body)
		stream.writer = newPaddedWriter(writer)
	}
	return stream, nil
}

func (o *naiveOutbound) DialUDP(context.Context) (packetConn, error) {
	return nil, errUDPUnsupported
}

func (o *naiveOutbound) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn != nil {
		return o.conn.Close()
	}
	return nil
}

type naiveConn struct {
	body   io.ReadCloser
	pipe   *io.PipeWriter
	cancel context.CancelFunc
	reader io.Reader
	writer io.Writer
	once   sync.Once
}

func (c *naiveConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *naiveConn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *naiveConn) CloseWrite() error           { return c.pipe.Close() }

func (c *naiveConn) Close() error {
	c.once.Do(func() {
		_ = c.pipe.Close()
		_ = c.body.Close()
		c.cancel()
	})
	return nil
}

func (c *naiveConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *naiveConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *naiveConn) SetDeadline(time.Time) error      { return nil }
func (c *naiveConn) SetReadDeadline(time.Time) error  { return nil }
func (c *naiveConn) SetWriteDeadline(time.Time) error { return nil }

const (
	paddedFrameCount   = 8
	paddedFrameHeader  = 3
	maxPaddedPayload   = 65535
	maxPaddingSize     = 255
	paddingHeaderName  = "Padding"
	paddingHeaderChars = "!#$()+<>?@[]^`{}"
)

// paddingHeaderValue is NaiveProxy's: 16 random symbols then '~' to a random 30-62 bytes.
func paddingHeaderValue() string {
	value := make([]byte, 30+rand.IntN(32))
	bits := rand.Uint64()
	for i := range 16 {
		value[i] = paddingHeaderChars[bits&15]
		bits >>= 4
	}
	for i := 16; i < len(value); i++ {
		value[i] = '~'
	}
	return string(value)
}

type paddedReader struct {
	source      io.Reader
	framesLeft  int
	payloadLeft int
	paddingLeft int
}

func newPaddedReader(source io.Reader) *paddedReader {
	return &paddedReader{source: source, framesLeft: paddedFrameCount}
}

func (r *paddedReader) Read(p []byte) (int, error) {
	for r.payloadLeft == 0 {
		if r.paddingLeft > 0 {
			if _, err := io.CopyN(io.Discard, r.source, int64(r.paddingLeft)); err != nil {
				return 0, io.ErrUnexpectedEOF
			}
			r.paddingLeft = 0
		}
		if r.framesLeft == 0 {
			return r.source.Read(p)
		}
		var header [paddedFrameHeader]byte
		if _, err := io.ReadFull(r.source, header[:]); err != nil {
			return 0, err
		}
		r.framesLeft--
		r.payloadLeft = int(binary.BigEndian.Uint16(header[:2]))
		r.paddingLeft = int(header[2])
	}
	if len(p) > r.payloadLeft {
		p = p[:r.payloadLeft]
	}
	n, err := r.source.Read(p)
	r.payloadLeft -= n
	if err == io.EOF && (r.payloadLeft > 0 || r.paddingLeft > 0) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type paddedWriter struct {
	sink       io.Writer
	framesLeft int
}

func newPaddedWriter(sink io.Writer) *paddedWriter {
	return &paddedWriter{sink: sink, framesLeft: paddedFrameCount}
}

func (w *paddedWriter) Write(p []byte) (int, error) {
	written := 0
	for w.framesLeft > 0 && len(p) > 0 {
		payload := p[:min(len(p), maxPaddedPayload)]
		paddingSize := rand.IntN(maxPaddingSize + 1)
		frame := make([]byte, paddedFrameHeader+len(payload)+paddingSize)
		binary.BigEndian.PutUint16(frame, uint16(len(payload)))
		frame[2] = byte(paddingSize)
		copy(frame[paddedFrameHeader:], payload)
		if _, err := w.sink.Write(frame); err != nil {
			return written, err
		}
		w.framesLeft--
		written += len(payload)
		p = p[len(payload):]
	}
	if len(p) == 0 {
		return written, nil
	}
	n, err := w.sink.Write(p)
	return written + n, err
}
