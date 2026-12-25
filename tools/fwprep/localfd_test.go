// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFirmwareFDClosesRightsOnReadError(t *testing.T) {
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p[1])
	rights := syscall.UnixRights(p[0])
	f, err := parseFirmwareFD(0, []byte{0}, rights, 0, io.EOF)
	if !errors.Is(err, io.EOF) || f != nil {
		t.Fatalf("got (%v, %v), want (nil, io.EOF)", f, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(p[0], &st); !errors.Is(err, syscall.EBADF) {
		syscall.Close(p[0])
		t.Fatalf("expected fd %d to be closed (EBADF), got %v", p[0], err)
	}
}

func TestFirmwareFDClosesMultipleOrInvalidMessages(t *testing.T) {
	var p1, p2, p3 [2]int
	if err := syscall.Pipe(p1[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p1[1])
	if err := syscall.Pipe(p2[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p2[1])
	rights := syscall.UnixRights(p1[0], p2[0])
	if f, err := parseFirmwareFD(1, []byte{1}, rights, 0, nil); err == nil || f != nil {
		t.Fatalf("expected error for two descriptors, got (%v, %v)", f, err)
	}
	var st syscall.Stat_t
	for _, fd := range []int{p1[0], p2[0]} {
		if err := syscall.Fstat(fd, &st); !errors.Is(err, syscall.EBADF) {
			syscall.Close(fd)
			t.Fatalf("expected rejected fd %d to be closed (EBADF), got %v", fd, err)
		}
	}

	if err := syscall.Pipe(p3[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(p3[1])
	rights = syscall.UnixRights(p3[0])
	if f, err := parseFirmwareFD(1, []byte{0}, rights, 0, nil); err == nil || f != nil {
		t.Fatalf("expected error for invalid marker byte, got (%v, %v)", f, err)
	}
	if err := syscall.Fstat(p3[0], &st); !errors.Is(err, syscall.EBADF) {
		syscall.Close(p3[0])
		t.Fatalf("expected fd %d with invalid marker to be closed (EBADF), got %v", p3[0], err)
	}
}

func TestFirmwareFD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fd.sock")
	f, e := os.CreateTemp(dir, "input")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString("firmware"); e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() {
		r, e := receiveFirmwareFD(path)
		if e == nil {
			defer r.Close()
			_, e = r.Seek(0, io.SeekStart)
			if e == nil {
				b := make([]byte, 8)
				_, e = io.ReadFull(r, b)
				if e == nil && string(b) != "firmware" {
					e = io.ErrUnexpectedEOF
				}
			}
		}
		result <- e
	}()
	var c *net.UnixConn
	for i := 0; i < 100; i++ {
		c, e = net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if e == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if _, _, e = c.WriteMsgUnix([]byte{1}, syscall.UnixRights(int(f.Fd())), nil); e != nil {
		t.Fatal(e)
	}
	if e = <-result; e != nil {
		t.Fatal(e)
	}
}
