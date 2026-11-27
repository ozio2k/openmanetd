// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 OpenMANET Universal contributors

package alfred_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	alfred "github.com/openmanet/openmanetd/internal/alfredsock"
)

// fakeDaemon speaks the daemon side of alfred's UNIX-socket protocol, as
// described in alfred's packet.h. Behavior switches let tests inject faults.
type fakeDaemon struct {
	ln  net.Listener
	mac net.HardwareAddr
	wg  sync.WaitGroup

	mu         sync.Mutex // protects the fields below
	records    map[uint8][]rawRecord
	perPacket  int  // records per PUSH_DATA packet (0 = all in one)
	sendTxEnd  bool // end replies with STATUS_TXEND instead of closing
	replyError bool // answer requests with STATUS_ERROR
	rawReply   []byte
	requests   int
}

type rawRecord struct {
	source  net.HardwareAddr
	version uint8
	data    []byte
}

func newFakeDaemon(t *testing.T) (*fakeDaemon, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "alfred.sock")
	ln, err := net.Listen("unix", path) //nolint:noctx // test listener
	require.NoError(t, err)

	d := &fakeDaemon{
		ln:      ln,
		mac:     net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01},
		records: map[uint8][]rawRecord{},
	}

	d.wg.Add(1)
	go d.serve()

	t.Cleanup(func() {
		_ = ln.Close()

		d.wg.Wait()
	})

	return d, path
}

func (d *fakeDaemon) serve() {
	defer d.wg.Done()

	for {
		conn, err := d.ln.Accept()
		if err != nil {
			return
		}

		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			defer func() { _ = conn.Close() }()

			d.handle(conn)
		}()
	}
}

func (d *fakeDaemon) handle(conn net.Conn) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}

	body := make([]byte, binary.BigEndian.Uint16(hdr[2:4]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}

	switch hdr[0] {
	case 0: // PUSH_DATA from a client: store each block under our own MAC
		d.store(body[4:])
	case 2: // REQUEST
		d.reply(conn, body[0], binary.BigEndian.Uint16(body[1:3]))
	}
}

func (d *fakeDaemon) store(p []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for len(p) >= 10 {
		typ, ver := p[6], p[7]
		n := int(binary.BigEndian.Uint16(p[8:10]))
		data := append([]byte(nil), p[10:10+n]...)
		d.records[typ] = append(d.records[typ], rawRecord{source: d.mac, version: ver, data: data})
		p = p[10+n:]
	}
}

func (d *fakeDaemon) reply(conn net.Conn, typ uint8, tx uint16) {
	d.mu.Lock()
	d.requests++
	raw, replyErr, txEnd, per := d.rawReply, d.replyError, d.sendTxEnd, d.perPacket
	// Include records of another type too: the client must filter them out.
	recs := append(append([]rawRecord(nil), d.records[typ]...), d.records[typ+1]...)
	d.mu.Unlock()

	if raw != nil {
		_, _ = conn.Write(raw)

		return
	}

	if replyErr {
		_, _ = conn.Write(status(4, tx))

		return
	}

	if per == 0 {
		per = len(recs) + 1
	}

	for seq := 0; len(recs) > 0; seq++ {
		n := min(per, len(recs))
		_, _ = conn.Write(pushData(tx, uint16(seq), typ, recs[:n])) //nolint:gosec // test data
		recs = recs[n:]
	}

	if txEnd {
		_, _ = conn.Write(status(3, tx))
	}
}

func (d *fakeDaemon) add(typ uint8, r rawRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.records[typ] = append(d.records[typ], r)
}

func (d *fakeDaemon) set(f func(*fakeDaemon)) {
	d.mu.Lock()
	defer d.mu.Unlock()

	f(d)
}

func (d *fakeDaemon) requestCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.requests
}

func status(kind uint8, tx uint16) []byte {
	b := []byte{kind, 0, 0, 4, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[4:6], tx)

	return b
}

// pushData builds one PUSH_DATA packet. Records whose type differs from want
// carry type want+1, so the reply mixes types.
func pushData(tx, seq uint16, want uint8, recs []rawRecord) []byte {
	var blocks bytes.Buffer

	for i, r := range recs {
		typ := want
		if i%2 == 1 && bytes.Equal(r.source, net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}) {
			typ = want + 1
		}

		blocks.Write(r.source)
		blocks.Write([]byte{typ, r.version, 0, 0})
		b := blocks.Bytes()
		binary.BigEndian.PutUint16(b[len(b)-2:], uint16(len(r.data))) //nolint:gosec // test data
		blocks.Write(r.data)
	}

	pkt := make([]byte, 8, 8+blocks.Len())
	pkt[0] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(4+blocks.Len())) //nolint:gosec // test data
	binary.BigEndian.PutUint16(pkt[4:6], tx)
	binary.BigEndian.PutUint16(pkt[6:8], seq)

	return append(pkt, blocks.Bytes()...)
}

func newClient(t *testing.T, path string) *alfred.Client {
	t.Helper()

	c, err := alfred.NewClient(alfred.WithSocketPath(path), alfred.WithTimeout(5*time.Second))
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	return c
}

func TestClient_setThenRequest(t *testing.T) {
	d, path := newFakeDaemon(t)
	c := newClient(t, path)

	require.NoError(t, c.Set(102, 3, []byte("hello mesh")))
	// Set is fire-and-forget, as with the real daemon: the record appears once
	// the daemon has processed the other connection.
	var recs []alfred.Record

	require.Eventually(t, func() bool {
		var err error

		recs, err = c.Request(102)

		return err == nil && len(recs) == 1
	}, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, d.mac, recs[0].Source)
	assert.Equal(t, uint8(3), recs[0].Version)
	assert.Equal(t, []byte("hello mesh"), recs[0].Data)
}

func TestClient_requestEmpty(t *testing.T) {
	_, path := newFakeDaemon(t)
	recs, err := newClient(t, path).Request(100)
	require.NoError(t, err)
	assert.Empty(t, recs)
}

func TestClient_requestManyPacketsAndTxEnd(t *testing.T) {
	for _, txEnd := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "txend"}[txEnd], func(t *testing.T) {
			d, path := newFakeDaemon(t)
			for i := range 7 {
				d.add(103, rawRecord{source: net.HardwareAddr{2, 0, 0, 0, 1, byte(i)}, version: 1, data: []byte{byte(i), 0xaa}})
			}

			d.set(func(f *fakeDaemon) { f.perPacket = 3; f.sendTxEnd = txEnd })

			recs, err := newClient(t, path).Request(103)
			require.NoError(t, err)
			require.Len(t, recs, 7)

			for i, r := range recs {
				assert.Equal(t, byte(i), r.Source[5])
				assert.Equal(t, []byte{byte(i), 0xaa}, r.Data)
			}
		})
	}
}

func TestClient_requestFiltersOtherTypes(t *testing.T) {
	d, path := newFakeDaemon(t)
	other := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}

	d.add(102, rawRecord{source: net.HardwareAddr{2, 0, 0, 0, 0, 1}, data: []byte("a")})
	d.add(102, rawRecord{source: other, data: []byte("other-type")})

	recs, err := newClient(t, path).Request(102)
	require.NoError(t, err)
	require.Len(t, recs, 1)
	assert.Equal(t, []byte("a"), recs[0].Data)
}

func TestClient_requestDaemonError(t *testing.T) {
	d, path := newFakeDaemon(t)
	d.set(func(f *fakeDaemon) { f.replyError = true })

	_, err := newClient(t, path).Request(102)
	require.ErrorIs(t, err, alfred.ErrDaemon)
}

func TestClient_requestMalformed(t *testing.T) {
	cases := map[string][]byte{
		"truncated body":        {0, 0, 0, 20, 1, 2},
		"push too short":        {0, 0, 0, 2, 0, 0},
		"block header cut":      {0, 0, 0, 8, 0, 0, 0, 0, 1, 2, 3, 4},
		"block longer than pkt": {0, 0, 0, 14, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 102, 0, 0, 50},
		"unknown packet type":   {9, 0, 0, 0},
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			d, path := newFakeDaemon(t)
			d.set(func(f *fakeDaemon) { f.rawReply = raw })

			_, err := newClient(t, path).Request(102)
			assert.Error(t, err)
		})
	}
}

func TestClient_setTooLarge(t *testing.T) {
	_, path := newFakeDaemon(t)
	err := newClient(t, path).Set(102, 0, make([]byte, 0xffff))
	assert.Error(t, err)
}

func TestClient_closed(t *testing.T) {
	_, path := newFakeDaemon(t)
	c := newClient(t, path)
	require.NoError(t, c.Close())
	_, err := c.Request(102)
	require.ErrorIs(t, err, alfred.ErrClosed)
	require.ErrorIs(t, c.Set(102, 0, nil), alfred.ErrClosed)
}

func TestClient_noDaemon(t *testing.T) {
	c := newClient(t, filepath.Join(t.TempDir(), "missing.sock"))
	_, err := c.Request(102)
	require.Error(t, err)
	assert.False(t, errors.Is(err, alfred.ErrClosed))
}

func TestClient_concurrentUse(t *testing.T) {
	d, path := newFakeDaemon(t)
	c := newClient(t, path)

	var wg sync.WaitGroup

	errs := make(chan error, 40) // one slot per operation below

	for i := range 20 {
		wg.Add(2)
		go func() {
			defer wg.Done()

			errs <- c.Set(102, 0, []byte{byte(i)})
		}()
		go func() {
			defer wg.Done()

			_, err := c.Request(102)
			errs <- err
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		assert.NoError(t, err)
	}

	assert.Equal(t, 20, d.requestCount())
}
