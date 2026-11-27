// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 OpenMANET Universal contributors

// Package alfred is a small, pure-Go client for the alfred daemon's UNIX-socket
// protocol (https://www.open-mesh.org/projects/alfred). It replaces the cgo
// go-alfred bindings, which had no license and compiled GPL-2.0-only alfred
// sources into openmanetd.
//
// Provenance: written from the packet layout in alfred's MIT-licensed
// packet.h and from the daemon's observable behavior on its socket. It
// contains no code from alfred's GPL-2.0 sources or from go-alfred. The
// exported API (Record, Client, ReadClient, WriteClient, ReadWriteClient,
// NewClient, WithSocketPath) matches what openmanetd used, so call sites only
// change their import path.
//
// Wire format (multi-byte fields in network byte order):
//
//	tlv        type u8 | version u8 | length u16   (length excludes the tlv)
//	request    tlv{REQUEST,0,3} | requested_type u8 | tx_id u16
//	push_data  tlv{PUSH_DATA,0,n} | tx_id u16 | seqno u16 | data...
//	data       source [6]u8 | tlv{type,version,len} | payload[len]
//	status     tlv{STATUS_TXEND or STATUS_ERROR,0,4} | tx_id u16 | seqno u16
//
// Every Request or Set uses its own connection, so a Client is safe for
// concurrent use without locking.
package alfred

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// DefaultSocketPath is where the alfred daemon listens by default.
const DefaultSocketPath = "/var/run/alfred.sock"

// DefaultTimeout bounds one Request or Set, including a secondary daemon's
// round trip to its primary.
const DefaultTimeout = 10 * time.Second

const (
	pktPushData    = 0
	pktRequest     = 2
	pktStatusTxEnd = 3
	pktStatusError = 4

	protoVersion = 0
	tlvLen       = 4
	txLen        = 4
	macLen       = 6
	dataHdrLen   = macLen + tlvLen
	requestLen   = 3
	maxBodyLen   = 0xffff
)

// ErrClosed is returned by a Client after Close.
var ErrClosed = errors.New("alfred client is closed")

// ErrDaemon is returned when the daemon answers with a transaction error.
var ErrDaemon = errors.New("alfred daemon reported an error")

// Record is one dataset stored by the alfred daemon.
type Record struct {
	Source  net.HardwareAddr
	Data    []byte
	Version uint8
}

// ReadClient retrieves records of one data type.
type ReadClient interface {
	Request(dataType uint8) ([]Record, error)
}

// WriteClient publishes this node's record of one data type.
type WriteClient interface {
	Set(dataType uint8, version uint8, payload []byte) error
}

// ReadWriteClient both publishes and retrieves records.
type ReadWriteClient interface {
	ReadClient
	WriteClient
}

type config struct {
	socketPath string
	timeout    time.Duration
}

// Option configures a Client.
type Option func(*config)

// WithSocketPath sets the daemon's UNIX socket path.
func WithSocketPath(path string) Option {
	return func(c *config) {
		if path != "" {
			c.socketPath = path
		}
	}
}

// WithTimeout sets the deadline for one Request or Set.
func WithTimeout(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// Client talks to one alfred daemon.
type Client struct {
	cfg    config
	closed atomic.Bool
}

var _ ReadWriteClient = (*Client)(nil)

// NewClient returns a client for the daemon at DefaultSocketPath, or at the
// path given with WithSocketPath. It does not connect until first use.
func NewClient(options ...Option) (*Client, error) {
	cfg := config{socketPath: DefaultSocketPath, timeout: DefaultTimeout}
	for _, o := range options {
		o(&cfg)
	}

	return &Client{cfg: cfg}, nil
}

// Close marks the client closed. Later calls return ErrClosed.
func (c *Client) Close() error {
	c.closed.Store(true)

	return nil
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	if c == nil || c.closed.Load() {
		return nil, ErrClosed
	}

	d := net.Dialer{Timeout: c.cfg.timeout}

	conn, err := d.DialContext(ctx, "unix", c.cfg.socketPath)
	if err != nil {
		return nil, fmt.Errorf("alfred: connect %s: %w", c.cfg.socketPath, err)
	}

	if err := conn.SetDeadline(time.Now().Add(c.cfg.timeout)); err != nil {
		_ = conn.Close() // already failing; the deadline error is the one to report

		return nil, fmt.Errorf("alfred: set deadline: %w", err)
	}

	return conn, nil
}

func txID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano() & 0xffff)
	}

	return binary.BigEndian.Uint16(b[:])
}

func putTLV(b []byte, typ, version uint8, length int) {
	b[0] = typ
	b[1] = version
	binary.BigEndian.PutUint16(b[2:4], uint16(length)) //nolint:gosec // callers bound length to maxBodyLen
}

// Request asks the daemon for all records of dataType.
func (c *Client) Request(dataType uint8) ([]Record, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout())
	defer cancel()

	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}

	defer func() { _ = conn.Close() }() // read-only use; nothing to flush

	req := make([]byte, tlvLen+requestLen)
	putTLV(req, pktRequest, protoVersion, requestLen)
	req[4] = dataType
	binary.BigEndian.PutUint16(req[5:7], txID())

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("alfred: send request: %w", err)
	}

	return readReply(conn, dataType)
}

func (c *Client) timeout() time.Duration {
	if c == nil {
		return DefaultTimeout
	}

	return c.cfg.timeout
}

// readReply reads packets until the daemon ends the transaction or closes the
// connection, collecting records of dataType.
func readReply(r io.Reader, dataType uint8) ([]Record, error) {
	var records []Record

	hdr := make([]byte, tlvLen)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if errors.Is(err, io.EOF) {
				// The daemon closes the connection after the last packet.
				return records, nil
			}

			return nil, fmt.Errorf("alfred: read reply: %w", err)
		}

		body := make([]byte, binary.BigEndian.Uint16(hdr[2:4]))
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("alfred: read reply body: %w", err)
		}

		switch hdr[0] {
		case pktPushData:
			recs, err := parsePushData(body, dataType)
			if err != nil {
				return nil, err
			}

			records = append(records, recs...)
		case pktStatusTxEnd:
			return records, nil
		case pktStatusError:
			return nil, fmt.Errorf("%w (data type %d)", ErrDaemon, dataType)
		default:
			return nil, fmt.Errorf("alfred: unexpected packet type %d in reply", hdr[0])
		}
	}
}

// parsePushData decodes the data blocks of one PUSH_DATA body.
func parsePushData(body []byte, want uint8) ([]Record, error) {
	if len(body) < txLen {
		return nil, fmt.Errorf("alfred: push_data too short (%d bytes)", len(body))
	}

	p := body[txLen:]

	var out []Record

	for len(p) > 0 {
		if len(p) < dataHdrLen {
			return nil, fmt.Errorf("alfred: truncated data block header (%d bytes)", len(p))
		}

		typ := p[macLen]
		ver := p[macLen+1]

		n := int(binary.BigEndian.Uint16(p[macLen+2 : macLen+4]))
		if len(p) < dataHdrLen+n {
			return nil, fmt.Errorf("alfred: data block claims %d bytes, %d left", n, len(p)-dataHdrLen)
		}

		if typ == want {
			src := make(net.HardwareAddr, macLen)
			copy(src, p[:macLen])

			data := make([]byte, n)
			copy(data, p[dataHdrLen:dataHdrLen+n])
			out = append(out, Record{Source: src, Version: ver, Data: data})
		}

		p = p[dataHdrLen+n:]
	}

	return out, nil
}

// Set publishes payload as this node's record of dataType. The daemon fills
// in the source address.
func (c *Client) Set(dataType uint8, version uint8, payload []byte) error {
	bodyLen := txLen + dataHdrLen + len(payload)
	if bodyLen > maxBodyLen {
		return fmt.Errorf("alfred: payload of %d bytes is too large", len(payload))
	}

	ctx, cancel := context.WithTimeout(context.Background(), c.timeout())
	defer cancel()

	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}

	defer func() { _ = conn.Close() }() // the write below already reported any failure

	pkt := make([]byte, tlvLen+bodyLen)
	putTLV(pkt, pktPushData, protoVersion, bodyLen)
	binary.BigEndian.PutUint16(pkt[4:6], txID())
	binary.BigEndian.PutUint16(pkt[6:8], 0) // seqno of the only packet
	d := pkt[tlvLen+txLen:]
	// d[0:6] is the source address: left zero, the daemon uses its own.
	putTLV(d[macLen:], dataType, version, len(payload))
	copy(d[dataHdrLen:], payload)

	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("alfred: send data: %w", err)
	}

	return nil
}
