package miniapp

import (
	"bufio"
	"crypto/sha1" // #nosec G505 -- SHA-1 is mandated by RFC 6455 Section 1.3 for Sec-WebSocket-Accept
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95C7-C5AB0DC85B11"

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA

	wsCloseNormal           = 1000
	wsCloseProtocolError    = 1002
	wsCloseMessageTooBig    = 1009
	wsClosePolicyViolation  = 1008
	wsCloseInternalError    = 1011
	wsMaxControlPayloadSize = 125
	wsWriteTimeout          = 15 * time.Second
)

var (
	errWSProtocol = errors.New("websocket protocol error")
	errWSTooLarge = errors.New("websocket message exceeds limit")
	errWSClosed   = errors.New("websocket closed")
)

// wsConn implements a minimal, zero-dependency RFC 6455 server-side WebSocket connection.
// All writes are serialized with writeMu; ReadMessage must be called from a single goroutine.
type wsConn struct {
	conn       net.Conn
	br         *bufio.Reader
	maxMsgSize int64
	writeMu    sync.Mutex
	closeOnce  sync.Once
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request, maxMsgSize int64) (*wsConn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, errWSProtocol
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return nil, errWSProtocol
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, errWSProtocol
	}

	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	decodedKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decodedKey) != 16 {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errWSProtocol
	}

	rc := http.NewResponseController(w)
	conn, brw, err := rc.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack websocket connection: %w", err)
	}

	// Clear any HTTP server read/write deadlines imposed before Hijack.
	_ = conn.SetDeadline(time.Time{})

	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := brw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := brw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if maxMsgSize <= 0 {
		maxMsgSize = 64 << 10
	}
	return &wsConn{
		conn:       conn,
		br:         brw.Reader,
		maxMsgSize: maxMsgSize,
	}, nil
}

func computeAcceptKey(key string) string {
	// #nosec G401 -- SHA-1 is required by RFC 6455 Section 1.3 WebSocket handshake.
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func (c *wsConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// ReadMessage reads one complete data message (text or binary), transparently
// handling client-masked frames, fragmented continuation frames, and ping/pong/close.
func (c *wsConn) ReadMessage(onPong func()) (opcode byte, payload []byte, err error) {
	var (
		fragOp byte
		buf    []byte
	)
	for {
		fin, op, frameData, rErr := c.readFrame()
		if rErr != nil {
			if errors.Is(rErr, errWSTooLarge) {
				c.CloseWithCode(wsCloseMessageTooBig, "message too large")
			} else if errors.Is(rErr, errWSProtocol) {
				c.CloseWithCode(wsCloseProtocolError, "protocol error")
			}
			return 0, nil, rErr
		}

		switch op {
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, frameData)
			continue
		case wsOpPong:
			if onPong != nil {
				onPong()
			}
			continue
		case wsOpClose:
			c.CloseWithCode(wsCloseNormal, "")
			return 0, nil, errWSClosed
		case wsOpText, wsOpBinary:
			if fragOp != 0 {
				c.CloseWithCode(wsCloseProtocolError, "unexpected data frame during fragmentation")
				return 0, nil, errWSProtocol
			}
			if fin {
				return op, frameData, nil
			}
			fragOp = op
			buf = frameData
		case wsOpContinuation:
			if fragOp == 0 {
				c.CloseWithCode(wsCloseProtocolError, "unexpected continuation frame")
				return 0, nil, errWSProtocol
			}
			if int64(len(buf))+int64(len(frameData)) > c.maxMsgSize {
				c.CloseWithCode(wsCloseMessageTooBig, "message too large")
				return 0, nil, errWSTooLarge
			}
			buf = append(buf, frameData...)
			if fin {
				return fragOp, buf, nil
			}
		default:
			c.CloseWithCode(wsCloseProtocolError, "unsupported opcode")
			return 0, nil, errWSProtocol
		}
	}
}

func (c *wsConn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	rsv := hdr[0] & 0x70
	op = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := int64(hdr[1] & 0x7F)

	// Reject reserved bits (no extensions negotiated) and unmasked client frames (RFC 6455 §5.1).
	if rsv != 0 || !masked {
		return false, 0, nil, errWSProtocol
	}

	isControl := op >= 0x8
	if isControl && (!fin || length > 125) {
		return false, 0, nil, errWSProtocol
	}

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		rawLen := binary.BigEndian.Uint64(ext[:])
		if rawLen > math.MaxInt64 {
			return false, 0, nil, errWSTooLarge
		}
		length = int64(rawLen)
		if length > c.maxMsgSize {
			return false, 0, nil, errWSTooLarge
		}
	}

	if length > c.maxMsgSize {
		return false, 0, nil, errWSTooLarge
	}

	var maskKey [4]byte
	if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
		return false, 0, nil, err
	}

	if length == 0 {
		return fin, op, nil, nil
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	for i := range payload {
		payload[i] ^= maskKey[i&3]
	}
	return fin, op, payload, nil
}

func (c *wsConn) WriteText(data []byte) error {
	return c.writeFrame(wsOpText, data)
}

func (c *wsConn) WriteBinary(data []byte) error {
	return c.writeFrame(wsOpBinary, data)
}

func (c *wsConn) WritePing() error {
	return c.writeFrame(wsOpPing, nil)
}

func (c *wsConn) writeFrame(op byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout)); err != nil {
		return err
	}

	var hdr [10]byte
	hdr[0] = 0x80 | (op & 0x0F)
	n := len(payload)
	hdrLen := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	if _, err := c.conn.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		_, err := c.conn.Write(payload)
		return err
	}
	return nil
}

func (c *wsConn) CloseWithCode(code uint16, reason string) {
	c.closeOnce.Do(func() {
		payload := make([]byte, 2+len(reason))
		if len(payload) > wsMaxControlPayloadSize {
			payload = payload[:wsMaxControlPayloadSize]
		}
		binary.BigEndian.PutUint16(payload[:2], code)
		copy(payload[2:], reason)
		_ = c.writeFrame(wsOpClose, payload)
		_ = c.conn.Close()
	})
}
