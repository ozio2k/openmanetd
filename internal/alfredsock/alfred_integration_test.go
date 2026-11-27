//go:build integration

// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 OpenMANET Universal contributors

package alfred_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	alfred "github.com/openmanet/openmanetd/internal/alfredsock"
)

// startAlfred runs the real alfred daemon (primary mode, no batman-adv) on a
// private socket. alfred needs an interface with an IPv6 link-local address
// (lo has none), named by OMU_ALFRED_IFACE, for example a dummy interface:
//
//	ip link add omu0 type dummy && ip link set omu0 up
//	OMU_ALFRED_IFACE=omu0 go test -tags integration ./internal/alfredsock
//
// The test is skipped when alfred or OMU_ALFRED_IFACE is missing.
func startAlfred(t *testing.T) string {
	t.Helper()

	bin, err := exec.LookPath("alfred")
	if err != nil {
		t.Skip("alfred daemon not installed")
	}

	iface := os.Getenv("OMU_ALFRED_IFACE")
	if iface == "" {
		t.Skip("OMU_ALFRED_IFACE not set (alfred needs an interface with a link-local address)")
	}

	sock := filepath.Join(t.TempDir(), "alfred.sock")
	ctx, cancel := context.WithCancel(context.Background())
	ifc, err := net.InterfaceByName(iface)
	require.NoError(t, err, "OMU_ALFRED_IFACE must name an existing interface")
	//nolint:gosec // test only: the interface name is checked above, and exec passes arguments without a shell
	cmd := exec.CommandContext(ctx, bin, "-i", ifc.Name, "-b", "none", "-m", "-f", "-u", sock)

	var stderr bytes.Buffer

	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()

		_ = cmd.Wait()
	})
	require.Eventually(t, func() bool {
		c, dialErr := (&net.Dialer{}).DialContext(ctx, "unix", sock)
		if dialErr != nil {
			return false
		}

		_ = c.Close()

		return true
	}, 10*time.Second, 50*time.Millisecond, "alfred did not start: %s", stderr.String())

	return sock
}

func alfredCLI(t *testing.T, sock string, stdin string, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(context.Background(), "alfred", append([]string{"-u", sock}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "alfred %v: %s", args, out)

	return string(out)
}

func TestIntegration_setReadByAlfredCLI(t *testing.T) {
	sock := startAlfred(t)
	c := newClient(t, sock)
	require.NoError(t, c.Set(110, 2, []byte("from-go-client")))
	assert.Eventually(t, func() bool {
		return strings.Contains(alfredCLI(t, sock, "", "-r", "110"), "from-go-client")
	}, 5*time.Second, 50*time.Millisecond)
}

func TestIntegration_alfredCLISetReadByRequest(t *testing.T) {
	sock := startAlfred(t)
	alfredCLI(t, sock, "from-alfred-cli", "-V", "5", "-s", "111")
	c := newClient(t, sock)

	var recs []alfred.Record

	require.Eventually(t, func() bool {
		var err error

		recs, err = c.Request(111)

		return err == nil && len(recs) == 1
	}, 5*time.Second, 50*time.Millisecond)
	assert.Equal(t, "from-alfred-cli", strings.TrimSpace(string(recs[0].Data)))
	assert.Equal(t, uint8(5), recs[0].Version)
	assert.Len(t, recs[0].Source, 6)
}

func TestIntegration_roundTripLargeAndEmpty(t *testing.T) {
	sock := startAlfred(t)
	c := newClient(t, sock)
	recs, err := c.Request(112)
	require.NoError(t, err)
	assert.Empty(t, recs)

	big := bytes.Repeat([]byte("0123456789abcdef"), 2048) // 32 KiB
	require.NoError(t, c.Set(112, 1, big))
	require.Eventually(t, func() bool {
		recs, err = c.Request(112)

		return err == nil && len(recs) == 1
	}, 5*time.Second, 50*time.Millisecond)
	assert.Equal(t, big, recs[0].Data)
}
