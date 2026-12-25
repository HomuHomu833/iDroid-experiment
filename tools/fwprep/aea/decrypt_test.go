// SPDX-License-Identifier: MIT

package aea

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/lzfse-cgo"
	"github.com/ulikunitz/xz"
	"golang.org/x/crypto/hkdf"
)

func TestDecryptSegmentLZVN(t *testing.T) {
	plain := bytes.Repeat([]byte("iDroid AEA LZVN segment\n"), 128)
	compressed := make([]byte, len(plain))
	n := lzfse.EncodeLZVNBuffer(plain, compressed)
	if n == 0 || n >= uint(len(plain)) {
		t.Fatalf("LZVN fixture did not compress: %d bytes", n)
	}
	compressed = compressed[:n]

	// Authenticate an encrypted segment so the test reaches decompression through
	// the same path as both the random-access reader and full archive decryption.
	job := decryptSegment{
		cluster:    1,
		index:      2,
		clusterPRK: bytes.Repeat([]byte{0x42}, sha256.Size),
		header: SegmentHeader{
			CompressedSize: uint32(len(compressed)),
			Checksum:       sha256.Sum256(plain),
		},
	}
	keyInfo := binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), job.index)
	var key headerKey
	if err := binary.Read(hkdf.Expand(sha256.New, job.clusterPRK, keyInfo), binary.LittleEndian, &key); err != nil {
		t.Fatal(err)
	}
	encrypted, err := cryptCTR(compressed, key.Key[:], key.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	job.mac = getHMAC(key.MAC[:], encrypted, nil)

	for _, tt := range []struct {
		name        string
		compression compressionType
		size        int
		wantErr     string
	}{
		{"valid", LZVN, len(plain), ""},
		{"short output", LZVN, len(plain) + 1, "invalid LZVN segment"},
		{"overlong output", LZVN, len(plain) - 1, "invalid LZVN segment"},
		{"LZ4 is unsupported", LZ4, len(plain), "unsupported compression type: LZ4"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			segment := job
			segment.header.DecompressedSize = uint32(tt.size)
			var decoder segmentDecoder
			got, err := decoder.decrypt(bytes.NewReader(encrypted), segment, tt.compression, Sha256)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("decrypt error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatal("decrypted segment differs from the original plaintext")
			}
		})
	}
}

func TestDecryptSegmentLZMA(t *testing.T) {
	plain := bytes.Repeat([]byte("iDroid AEA LZMA segment\n"), 64)
	var stream bytes.Buffer
	zw, err := xz.NewWriter(&stream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := stream.Bytes()

	job := decryptSegment{
		cluster:    1,
		index:      3,
		clusterPRK: bytes.Repeat([]byte{0x42}, sha256.Size),
		header: SegmentHeader{
			CompressedSize:   uint32(len(compressed)),
			DecompressedSize: uint32(len(plain)),
			Checksum:         sha256.Sum256(plain),
		},
	}
	keyInfo := binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), job.index)
	var key headerKey
	if err := binary.Read(hkdf.Expand(sha256.New, job.clusterPRK, keyInfo), binary.LittleEndian, &key); err != nil {
		t.Fatal(err)
	}
	encrypted, err := cryptCTR(compressed, key.Key[:], key.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	job.mac = getHMAC(key.MAC[:], encrypted, nil)

	var decoder segmentDecoder
	got, err := decoder.decrypt(bytes.NewReader(encrypted), job, LZMA, Sha256)
	if err != nil {
		t.Fatalf("LZMA segment: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("decrypted LZMA segment differs from the original plaintext")
	}
}

func buildTestArchive(t *testing.T, key, plain []byte, corruptSegment bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	hdr := Header{
		Magic:                    [4]byte{'A', 'E', 'A', '1'},
		ProfileAndScryptStrength: uint32(SymmetricEncryption),
		AuthDataLength:           0,
	}
	if err := binary.Write(&buf, binary.LittleEndian, hdr); err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x11}, 32)
	buf.Write(salt)
	mainKey, err := deriveKey(key, salt, binary.LittleEndian.AppendUint32([]byte(MainKeyInfo), hdr.ProfileAndScryptStrength))
	if err != nil {
		t.Fatal(err)
	}
	clusterKey, material, err := clusterKeyMaterial(mainKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	prk := hkdf.Extract(sha256.New, clusterKey, nil)
	segKeyInfo := binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), 0)
	var segKey headerKey
	if err := binary.Read(hkdf.Expand(sha256.New, prk, segKeyInfo), binary.LittleEndian, &segKey); err != nil {
		t.Fatal(err)
	}
	segEnc, err := cryptCTR(plain, segKey.Key[:], segKey.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	segMAC := getHMAC(segKey.MAC[:], segEnc, nil)

	entrySize := 8 + int(checksumSize[Sha256])
	segHeadersPlain := make([]byte, entrySize)
	binary.LittleEndian.PutUint32(segHeadersPlain[0:], uint32(len(plain)))
	binary.LittleEndian.PutUint32(segHeadersPlain[4:], uint32(len(segEnc)))
	sum := sha256.Sum256(plain)
	copy(segHeadersPlain[8:], sum[:])
	segHeadersEnc, err := cryptCTR(segHeadersPlain, material.Key[:], material.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	var nextClusterMAC HMAC
	macs := make([]byte, 32+32)
	copy(macs[:32], nextClusterMAC[:])
	copy(macs[32:], segMAC[:])
	clusterMAC := getHMAC(material.MAC[:], segHeadersEnc, macs)

	var rootHdrKey headerKey
	if err := binary.Read(hkdf.New(sha256.New, mainKey, []byte{}, []byte(RootHeaderEncryptedKeyInfo)), binary.LittleEndian, &rootHdrKey); err != nil {
		t.Fatal(err)
	}
	totalSize := uint64(buf.Len()+binary.Size(encRootHeader{})+len(segHeadersEnc)+len(macs)+len(segEnc))
	root := RootHeader{
		FileSize:           uint64(len(plain)),
		EncyptedSize:       totalSize,
		SegmentSize:        uint32(max(len(plain), 64)),
		SegmentsPerCluster: 1,
		Compression:        NONE,
		Checksum:           Sha256,
	}
	var rootPlain bytes.Buffer
	if err := binary.Write(&rootPlain, binary.LittleEndian, root); err != nil {
		t.Fatal(err)
	}
	rootEnc, err := cryptCTR(rootPlain.Bytes(), rootHdrKey.Key[:], rootHdrKey.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	var encRoot encRootHeader
	copy(encRoot.Data[:], rootEnc)
	encRoot.ClusterHmac = clusterMAC
	encRoot.Hmac, err = getRootHeaderHMAC(rootHdrKey.MAC[:], encRoot.Data[:], encRoot.ClusterHmac, bytes.NewReader(nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, encRoot); err != nil {
		t.Fatal(err)
	}
	buf.Write(segHeadersEnc)
	buf.Write(macs)
	if corruptSegment && len(segEnc) > 0 {
		segEnc[0] ^= 0xff
	}
	buf.Write(segEnc)
	return buf.Bytes()
}

func TestDecryptAtomicAndSymlinkSafe(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x23}, 32)
	plain := []byte("iDroid AEA atomic decrypt output")

	validIn := filepath.Join(dir, "valid.aea")
	if err := os.WriteFile(validIn, buildTestArchive(t, key, plain, false), 0600); err != nil {
		t.Fatal(err)
	}
	badIn := filepath.Join(dir, "corrupt.aea")
	if err := os.WriteFile(badIn, buildTestArchive(t, key, plain, true), 0600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "out.bin")
	if err := Decrypt(validIn, out, key); err != nil {
		t.Fatalf("Decrypt valid: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("got %q (err=%v), want %q", got, err, plain)
	}

	// Failed decryption must not leave a partial file or clobber an existing output.
	absentOut := filepath.Join(dir, "absent.bin")
	if err := Decrypt(badIn, absentOut, key); err == nil {
		t.Fatal("expected corrupt archive to fail")
	}
	if _, err := os.Lstat(absentOut); !os.IsNotExist(err) {
		t.Fatalf("corrupt Decrypt left output behind: err=%v", err)
	}
	sentinel := []byte("existing-good-output")
	if err := os.WriteFile(out, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Decrypt(badIn, out, key); err == nil {
		t.Fatal("expected corrupt archive to fail over existing output")
	}
	got, err = os.ReadFile(out)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("existing output modified: got %q (err=%v)", got, err)
	}

	// Refuse symlink output and leave target intact.
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	linkOut := filepath.Join(dir, "link.bin")
	if err := os.Symlink(target, linkOut); err != nil {
		t.Fatal(err)
	}
	if err := Decrypt(validIn, linkOut, key); err == nil {
		t.Fatal("expected symlink output to be refused")
	}
	got, err = os.ReadFile(target)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("symlink target modified: got %q (err=%v)", got, err)
	}

	// Refuse directory input.
	if err := Decrypt(dir, absentOut, key); err == nil {
		t.Fatal("expected directory input to fail")
	}

	// Preserve OS resolution of symlink/../name paths rather than cleaning lexically.
	realParent := filepath.Join(dir, "real-parent")
	realInner := filepath.Join(realParent, "inner")
	if err := os.MkdirAll(realInner, 0700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(realInner, dirLink); err != nil {
		t.Fatal(err)
	}
	indirectOut := dirLink + string(filepath.Separator) + ".." + string(filepath.Separator) + "indirect.bin"
	if err := Decrypt(validIn, indirectOut, key); err != nil {
		t.Fatalf("Decrypt through symlink/../ path: %v", err)
	}
	got, err = os.ReadFile(filepath.Join(realParent, "indirect.bin"))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("indirect output mismatch: got %q (err=%v), want %q", got, err, plain)
	}
	if _, err := os.Lstat(filepath.Join(dir, "indirect.bin")); !os.IsNotExist(err) {
		t.Fatalf("indirect output landed in lexical parent: err=%v", err)
	}

	// Refuse overwriting a read-only regular destination when running unprivileged.
	if os.Geteuid() != 0 {
		roOut := filepath.Join(dir, "readonly.bin")
		if err := os.WriteFile(roOut, sentinel, 0444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(roOut, 0600) })
		if err := Decrypt(validIn, roOut, key); err == nil {
			t.Fatal("expected read-only destination to be refused")
		}
		got, err = os.ReadFile(roOut)
		if err != nil || !bytes.Equal(got, sentinel) {
			t.Fatalf("read-only destination modified: got %q (err=%v)", got, err)
		}
	}

	// No temp files may remain after success or failure.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".aea-decrypt-") {
			t.Fatalf("leftover temp file: %s", entry.Name())
		}
	}
}
