// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSparseImageReadAtNegativeOffset(t *testing.T) {
	raw := make([]byte, sparseHeader)
	copy(raw, "sprs")
	be := binary.BigEndian
	be.PutUint32(raw[4:], 3)
	be.PutUint32(raw[8:], 2048) // 1 MiB bands
	be.PutUint32(raw[16:], 2048)
	s, err := openSparseImage(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, err := s.ReadAt(buf, -1); err == nil || n != 0 {
		t.Fatalf("negative offset read returned %d, %v; want error", n, err)
	}
}
