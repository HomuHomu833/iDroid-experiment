// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func makeDecmpfsAttr(kind uint32, size uint64, payload []byte) []byte {
	attr := make([]byte, 16+len(payload))
	binary.LittleEndian.PutUint32(attr[0:], decmpfsMagic)
	binary.LittleEndian.PutUint32(attr[4:], kind)
	binary.LittleEndian.PutUint64(attr[8:], size)
	copy(attr[16:], payload)
	return attr
}

func zlibCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeType4Fork(chunks [][]byte, offOverride uint32, trailing int) []byte {
	tableLen := 8 + 8*len(chunks)
	dataLen := tableLen
	for _, ch := range chunks {
		dataLen += len(ch)
	}
	rsrc := make([]byte, 16+dataLen+trailing)
	binary.BigEndian.PutUint32(rsrc[0:], 16)
	binary.BigEndian.PutUint32(rsrc[8:], uint32(dataLen))
	binary.LittleEndian.PutUint32(rsrc[16:], uint32(dataLen-4))
	binary.LittleEndian.PutUint32(rsrc[20:], uint32(len(chunks)))
	cur := tableLen
	for i, ch := range chunks {
		off := uint32(cur - 4)
		if i == 0 && offOverride != 0xffffffff {
			off = offOverride
		}
		binary.LittleEndian.PutUint32(rsrc[16+8+8*i:], off)
		binary.LittleEndian.PutUint32(rsrc[16+12+8*i:], uint32(len(ch)))
		copy(rsrc[16+cur:], ch)
		cur += len(ch)
	}
	return rsrc
}

func TestDecmpfsZlibTrailingData(t *testing.T) {
	want := []byte("hello decmpfs")
	goodZ := zlibCompress(t, want)
	extraZ := zlibCompress(t, append(append([]byte{}, want...), '!'))

	// Inline type 3.
	var out bytes.Buffer
	if err := decmpfsWrite(&out, makeDecmpfsAttr(3, uint64(len(want)), goodZ), nil, 0); err != nil {
		t.Fatalf("inline valid zlib failed: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("inline mismatch: got %q want %q", out.Bytes(), want)
	}
	if err := decmpfsWrite(&out, makeDecmpfsAttr(3, uint64(len(want)), extraZ), nil, 0); err == nil {
		t.Fatal("inline zlib with trailing decompressed data unexpectedly succeeded")
	}

	// Resource-fork type 4.
	goodFork := makeType4Fork([][]byte{goodZ}, 0xffffffff, 0)
	out.Reset()
	if err := decmpfsWrite(&out, makeDecmpfsAttr(4, uint64(len(want)), nil), bytes.NewReader(goodFork), int64(len(goodFork))); err != nil {
		t.Fatalf("type 4 valid zlib failed: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("type 4 mismatch: got %q want %q", out.Bytes(), want)
	}
	badFork := makeType4Fork([][]byte{extraZ}, 0xffffffff, 0)
	if err := decmpfsWrite(&out, makeDecmpfsAttr(4, uint64(len(want)), nil), bytes.NewReader(badFork), int64(len(badFork))); err == nil {
		t.Fatal("type 4 zlib with trailing decompressed data unexpectedly succeeded")
	}
}

func TestDecmpfsNegativeSize(t *testing.T) {
	if _, err := decmpfsBlock(3, zlibCompress(t, []byte("x")), -1); err == nil {
		t.Fatal("negative size unexpectedly succeeded")
	}
}

func TestDecmpfsResourceBounds(t *testing.T) {
	// Type 4 chunk overlapping the offset table (off == 0 -> at == dataAt + 4).
	overlap := makeType4Fork([][]byte{zlibCompress(t, []byte("abc"))}, 0, 0)
	if _, err := decmpfsChunks(4, bytes.NewReader(overlap), int64(len(overlap)), 3); err == nil {
		t.Fatal("type 4 overlapping chunk unexpectedly accepted")
	}

	// Type 4 chunk extending past dataAt+dataLen into trailing resource map bytes,
	// while still remaining inside the overall resource fork (at+n < rsrcSize).
	pastData := makeType4Fork([][]byte{zlibCompress(t, []byte("abc"))}, 0xffffffff, 8)
	binary.LittleEndian.PutUint32(pastData[16+12:], uint32(len(pastData)-32-4))
	if _, err := decmpfsChunks(4, bytes.NewReader(pastData), int64(len(pastData)), 3); err == nil {
		t.Fatal("type 4 chunk past dataLen unexpectedly accepted")
	}

	// Type 4 huge declared uncompressed size with tiny corrupt header must fail without large allocation.
	var tiny [16]byte
	if _, err := decmpfsChunks(4, bytes.NewReader(tiny[:]), int64(len(tiny)), 1<<38); err == nil {
		t.Fatal("type 4 huge size with corrupt header unexpectedly accepted")
	}

	// Type 10 negative rsrcSize and short table.
	if _, err := decmpfsChunks(10, bytes.NewReader(nil), -1, 16); err == nil {
		t.Fatal("type 10 negative rsrcSize unexpectedly accepted")
	}
	if _, err := decmpfsChunks(10, bytes.NewReader(make([]byte, 4)), 4, 16); err == nil {
		t.Fatal("type 10 short table unexpectedly accepted")
	}

	// Empty resource-backed files succeed with zero bytes written.
	for _, kind := range []uint32{4, 10} {
		var out bytes.Buffer
		if err := decmpfsWrite(&out, makeDecmpfsAttr(kind, 0, nil), nil, 0); err != nil {
			t.Fatalf("empty type %d failed: %v", kind, err)
		}
		if out.Len() != 0 {
			t.Fatalf("empty type %d wrote %d bytes", kind, out.Len())
		}
	}
}

type shortReaderAt struct {
	data     []byte
	failOff  int64
	returnN  int
	returnEr error
}

func (s shortReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if s.failOff >= 0 && off == s.failOff {
		if s.returnN > 0 && s.returnN <= len(p) && int(off)+s.returnN <= len(s.data) {
			copy(p[:s.returnN], s.data[off:off+int64(s.returnN)])
		}
		return s.returnN, s.returnEr
	}
	if off < 0 || off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestDecmpfsShortReadNoStaleReuse(t *testing.T) {
	// Two uncompressed chunks (type 10): chunk 0 is 64 KiB, chunk 1 is 16 bytes.
	const total = decmpfsChunk + 16
	tableLen := 4 * (2 + 1)
	rsrc := make([]byte, tableLen+total)
	binary.LittleEndian.PutUint32(rsrc[0:], uint32(tableLen))
	binary.LittleEndian.PutUint32(rsrc[4:], uint32(tableLen+decmpfsChunk))
	binary.LittleEndian.PutUint32(rsrc[8:], uint32(tableLen+total))
	for i := 0; i < decmpfsChunk; i++ {
		rsrc[tableLen+i] = 'A'
	}
	for i := 0; i < 16; i++ {
		rsrc[tableLen+decmpfsChunk+i] = 'B'
	}

	// Short read with io.EOF on chunk 1 must return ErrUnexpectedEOF, never repeat 'A' bytes.
	var out bytes.Buffer
	srChunk := shortReaderAt{
		data:     rsrc,
		failOff:  int64(tableLen + decmpfsChunk),
		returnN:  0,
		returnEr: io.EOF,
	}
	err := decmpfsWrite(&out, makeDecmpfsAttr(10, total, nil), srChunk, int64(len(rsrc)))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF on short chunk read, got %v", err)
	}

	// Short read with io.EOF on offset table must also fail with ErrUnexpectedEOF.
	srTable := shortReaderAt{
		data:     rsrc,
		failOff:  0,
		returnN:  4,
		returnEr: io.EOF,
	}
	if _, err := decmpfsChunks(10, srTable, int64(len(rsrc)), total); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF on short table read, got %v", err)
	}
}
