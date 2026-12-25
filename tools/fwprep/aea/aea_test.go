// SPDX-License-Identifier: MIT

package aea

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGetPrivateKeyFallsBackToIPv4AfterReset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("pem-key-data"))
	}))
	defer srv.Close()

	oldDial, oldDelay := fcsDialContext, fcsRetryDelay
	t.Cleanup(func() {
		fcsDialContext = oldDial
		fcsRetryDelay = oldDelay
	})
	fcsRetryDelay = 0

	var seen []string
	base := &net.Dialer{}
	fcsDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		seen = append(seen, network)
		if network == "tcp" {
			// Simulate a TCP connection that succeeds then drops/resets on read,
			// which Go's Happy Eyeballs does not fall back from.
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		return base.DialContext(ctx, network, addr)
	}

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	got, err := md.GetPrivateKey(nil)
	if err != nil {
		t.Fatalf("GetPrivateKey failed: %v", err)
	}
	if !bytes.Equal(got[srv.URL], []byte("pem-key-data")) {
		t.Fatalf("unexpected key: %q", got[srv.URL])
	}
	if !slices.Equal(seen, []string{"tcp", "tcp4"}) {
		t.Fatalf("dial order = %v, want [tcp tcp4]", seen)
	}
}

func TestGetPrivateKeyRetriesDualStackOnIPv6OnlyTransientFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ipv6-only-key"))
	}))
	defer srv.Close()

	oldDial, oldDelay := fcsDialContext, fcsRetryDelay
	t.Cleanup(func() {
		fcsDialContext = oldDial
		fcsRetryDelay = oldDelay
	})
	fcsRetryDelay = 0

	var seen []string
	var calls int
	base := &net.Dialer{}
	fcsDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		seen = append(seen, network)
		if calls == 1 {
			return nil, errors.New("temporary reset")
		}
		if network == "tcp4" {
			return nil, errors.New("network is unreachable")
		}
		return base.DialContext(ctx, network, addr)
	}

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	got, err := md.GetPrivateKey(nil)
	if err != nil {
		t.Fatalf("GetPrivateKey failed: %v", err)
	}
	if !bytes.Equal(got[srv.URL], []byte("ipv6-only-key")) {
		t.Fatalf("unexpected key: %q", got[srv.URL])
	}
	if !slices.Equal(seen, []string{"tcp", "tcp4", "tcp"}) {
		t.Fatalf("dial order = %v, want [tcp tcp4 tcp]", seen)
	}
}

func TestGetPrivateKeyDoesNotRetryOn404(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	if _, err := md.GetPrivateKey(nil); err == nil {
		t.Fatal("expected error for 404")
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func TestGetPrivateKeyRetriesOn5xx(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("recovered-key"))
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	got, err := md.GetPrivateKey(nil)
	if err != nil {
		t.Fatalf("GetPrivateKey failed: %v", err)
	}
	if !bytes.Equal(got[srv.URL], []byte("recovered-key")) {
		t.Fatalf("unexpected key: %q", got[srv.URL])
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", hits.Load())
	}
}

func TestGetPrivateKeyRejectsOversizedResponse(t *testing.T) {
	var hits atomic.Int32
	oversized := bytes.Repeat([]byte("A"), maxFCSKeyBytes+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write(oversized)
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	_, err := md.GetPrivateKey(nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("got err = %v, want oversized response error", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func TestGetPrivateKeyOversizedResponseWithReadErrorDoesNotRetry(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2097152")
		w.WriteHeader(http.StatusOK)
		w.Write(bytes.Repeat([]byte("A"), maxFCSKeyBytes+1))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				conn.Close()
			}
		}
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	_, err := md.GetPrivateKey(nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("got err = %v, want oversized response error", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func TestGetPrivateKey404WithOversizedBodyReturnsStatusError(t *testing.T) {
	var hits atomic.Int32
	closed := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "2097152")
		w.WriteHeader(http.StatusNotFound)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
		close(closed)
	}))
	defer srv.Close()

	oldDelay := fcsRetryDelay
	t.Cleanup(func() { fcsRetryDelay = oldDelay })
	fcsRetryDelay = 0

	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(srv.URL)}
	_, err := md.GetPrivateKey(nil)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("got err = %v, want HTTP 404 error", err)
	}
	<-closed
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func makeTestAEA(magic [4]byte, rawEntries ...[]byte) []byte {
	var auth bytes.Buffer
	for _, entry := range rawEntries {
		binary.Write(&auth, binary.LittleEndian, uint32(4+len(entry)))
		auth.Write(entry)
	}
	var out bytes.Buffer
	hdr := Header{Magic: magic, AuthDataLength: uint32(auth.Len())}
	binary.Write(&out, binary.LittleEndian, &hdr)
	out.Write(auth.Bytes())
	return out.Bytes()
}

func TestReadMetadataValidation(t *testing.T) {
	magic := [4]byte{'A', 'E', 'A', '1'}

	t.Run("valid", func(t *testing.T) {
		data := makeTestAEA(magic, []byte("encryption_key\x00deadbeef"), []byte("k2\x00v2"))
		md, err := ReadMetadata(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("ReadMetadata failed: %v", err)
		}
		if string(md["encryption_key"]) != "deadbeef" || string(md["k2"]) != "v2" {
			t.Fatalf("unexpected metadata: %v", md)
		}
	})

	t.Run("quotes invalid magic", func(t *testing.T) {
		data := makeTestAEA([4]byte{'X', '\n', '\x00', 'Y'})
		_, err := ReadMetadata(bytes.NewReader(data), int64(len(data)))
		if err == nil || !strings.Contains(err.Error(), `\n`) {
			t.Fatalf("got err = %v, want quoted magic error", err)
		}
	})

	t.Run("rejects empty key", func(t *testing.T) {
		data := makeTestAEA(magic, []byte("\x00val"))
		_, err := ReadMetadata(bytes.NewReader(data), int64(len(data)))
		if err == nil || !strings.Contains(err.Error(), "empty key") {
			t.Fatalf("got err = %v, want empty key error", err)
		}
	})

	t.Run("rejects duplicate key", func(t *testing.T) {
		data := makeTestAEA(magic, []byte("encryption_key\x00aaaa"), []byte("encryption_key\x00bbbb"))
		_, err := ReadMetadata(bytes.NewReader(data), int64(len(data)))
		if err == nil || !strings.Contains(err.Error(), "duplicate key") {
			t.Fatalf("got err = %v, want duplicate key error", err)
		}
	})

	t.Run("bounds long duplicate key in error", func(t *testing.T) {
		longKey := bytes.Repeat([]byte("k"), 1024)
		entry := append(append([]byte(nil), longKey...), '\x00', 'v')
		data := makeTestAEA(magic, entry, entry)
		_, err := ReadMetadata(bytes.NewReader(data), int64(len(data)))
		if err == nil || !strings.Contains(err.Error(), "duplicate key") || !strings.Contains(err.Error(), "1024 bytes") {
			t.Fatalf("got err = %v, want bounded duplicate key error", err)
		}
		if len(err.Error()) > 200 {
			t.Fatalf("duplicate key error too long (%d bytes): %s", len(err.Error()), err.Error())
		}
	})
}
