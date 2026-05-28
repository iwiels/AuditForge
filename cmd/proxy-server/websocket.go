package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-5AB9DC11B85B"

type WSFrameDirection string

const (
	WSFrameSent     WSFrameDirection = "sent"
	WSFrameReceived WSFrameDirection = "received"
)

type WSOpcode int

const (
	WSOpContinuation WSOpcode = 0
	WSOpText         WSOpcode = 1
	WSOpBinary       WSOpcode = 2
	WSOpClose        WSOpcode = 8
	WSOpPing         WSOpcode = 9
	WSOpPong         WSOpcode = 10
)

type WSFrame struct {
	ID              string           `json:"id"`
	RequestID       string           `json:"request_id"`
	Direction       WSFrameDirection `json:"direction"`
	Opcode          WSOpcode         `json:"opcode"`
	Payload         []byte           `json:"payload,omitempty"`
	Masked          bool             `json:"masked"`
	Timestamp       time.Time        `json:"timestamp"`
	IsIntercepted   bool             `json:"is_intercepted"`
	InterceptAction string           `json:"intercept_action,omitempty"`
}

type WebSocketEngine struct {
	mu           sync.RWMutex
	framesByReq  map[string][]*WSFrame
	interceptReq map[string]bool
	proxy        *ProxyServer
}

func NewWebSocketEngine(proxy *ProxyServer) *WebSocketEngine {
	return &WebSocketEngine{
		framesByReq:  make(map[string][]*WSFrame),
		interceptReq: make(map[string]bool),
		proxy:        proxy,
	}
}

func (w *WebSocketEngine) RecordFrame(requestID string, direction WSFrameDirection, opcode WSOpcode, payload []byte, masked bool) *WSFrame {
	frame := &WSFrame{
		ID:        uuid.New().String(),
		RequestID: requestID,
		Direction: direction,
		Opcode:    opcode,
		Payload:   payload,
		Masked:    masked,
		Timestamp: time.Now(),
	}
	if w.shouldIntercept(requestID) {
		frame.IsIntercepted = true
	}
	w.mu.Lock()
	w.framesByReq[requestID] = append(w.framesByReq[requestID], frame)
	w.mu.Unlock()
	if err := w.proxy.storage.SaveWebSocketFrame(frame); err != nil {
		w.proxy.logger.Printf("failed to save WS frame: %v", err)
	}
	return frame
}

func (w *WebSocketEngine) GetFrames(requestID string, limit int) ([]*WSFrame, error) {
	return w.proxy.storage.GetWebSocketFrames(requestID, limit)
}

func (w *WebSocketEngine) EnableInterception(requestIDPattern string) {
	w.mu.Lock()
	w.interceptReq[requestIDPattern] = true
	w.mu.Unlock()
}

func (w *WebSocketEngine) shouldIntercept(requestID string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	for pattern := range w.interceptReq {
		if matchPattern(pattern, requestID) {
			return true
		}
	}
	return false
}

// ReadWSFrame reads one WebSocket frame from a reader (RFC 6455).
func ReadWSFrame(r io.Reader) (opcode WSOpcode, payload []byte, masked bool, err error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return 0, nil, false, err
	}
	opcode = WSOpcode(header[0] & 0x0F)
	masked = (header[1] & 0x80) != 0
	length := int64(header[1] & 0x7F)
	switch {
	case length == 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(r, ext); err != nil {
			return 0, nil, false, err
		}
		length = int64(binary.BigEndian.Uint16(ext))
	case length == 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(r, ext); err != nil {
			return 0, nil, false, err
		}
		length = int64(binary.BigEndian.Uint64(ext))
	}
	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(r, maskKey); err != nil {
			return 0, nil, false, err
		}
	}
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, false, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return opcode, payload, masked, nil
}

// WriteWSFrame writes one WebSocket frame to a writer (unmasked, server-to-client).
func WriteWSFrame(w io.Writer, opcode WSOpcode, payload []byte) error {
	var finOpcode byte = 0x80
	switch opcode {
	case WSOpText:
		finOpcode |= byte(WSOpText)
	case WSOpBinary:
		finOpcode |= byte(WSOpBinary)
	case WSOpClose:
		finOpcode |= byte(WSOpClose)
	case WSOpPing:
		finOpcode |= byte(WSOpPing)
	case WSOpPong:
		finOpcode |= byte(WSOpPong)
	default:
		return fmt.Errorf("unsupported opcode for writing: %d", opcode)
	}

	buf := []byte{finOpcode}
	length := len(payload)
	switch {
	case length <= 125:
		buf = append(buf, byte(length))
	case length <= 65535:
		buf = append(buf, 126)
		ext := make([]byte, 2)
		binary.BigEndian.PutUint16(ext, uint16(length))
		buf = append(buf, ext...)
	default:
		buf = append(buf, 127)
		ext := make([]byte, 8)
		binary.BigEndian.PutUint64(ext, uint64(length))
		buf = append(buf, ext...)
	}
	if length > 0 {
		buf = append(buf, payload...)
	}
	_, err := w.Write(buf)
	return err
}

// IsWebSocketUpgrade checks if request is a WebSocket upgrade.
func IsWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
}

// WebSocketAcceptKey computes the Sec-WebSocket-Accept value.
func WebSocketAcceptKey(key string) string {
	h := sha1.New()
	h.Write([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
