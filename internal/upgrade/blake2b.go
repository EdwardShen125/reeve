package upgrade

import (
	"encoding/binary"
	"math/bits"
)

// blake2b512 is BLAKE2b (RFC 7693) with a 64-byte digest, no key, no salt
// and no personalization: the hash of minisign's prehashed mode, which the
// standard library lacks (x/crypto/blake2b would be a module dependency
// for this). Test vectors: RFC 7693's and OpenSSL's, plus the real
// minisign signature in testdata, which verifies only if this agrees with
// the tool.
func blake2b512(msg []byte) [64]byte {
	h := blake2bIV
	h[0] ^= 0x01010000 ^ 64 // key length 0, digest length 64
	var t0, t1 uint64       // the byte count before the block being compressed
	var block [128]byte
	for len(msg) > blake2bBlock {
		copy(block[:], msg[:blake2bBlock])
		t0, t1 = add128(t0, t1, blake2bBlock)
		blake2bCompress(&h, &block, t0, t1, false)
		msg = msg[blake2bBlock:]
	}
	// The last block, zero-padded; the empty message has one, of no bytes.
	copy(block[:], msg)
	clear(block[len(msg):])
	t0, t1 = add128(t0, t1, uint64(len(msg)))
	blake2bCompress(&h, &block, t0, t1, true)
	var sum [64]byte
	for i, x := range h {
		binary.LittleEndian.PutUint64(sum[i*8:], x)
	}
	return sum
}

const blake2bBlock = 128

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [10][16]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

func add128(lo, hi, n uint64) (uint64, uint64) {
	lo += n
	if lo < n {
		hi++
	}
	return lo, hi
}

// blake2bCompress is F in RFC 7693 section 3.3: twelve rounds of the G
// mixing function over the block's sixteen little-endian words, the count
// in v[12..13] and the final-block flag in v[14].
func blake2bCompress(h *[8]uint64, block *[blake2bBlock]byte, t0, t1 uint64, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[i*8:])
	}
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= t0
	v[13] ^= t1
	if last {
		v[14] = ^v[14]
	}
	for r := range 12 {
		s := &blake2bSigma[r%10]
		blake2bG(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
		blake2bG(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
		blake2bG(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
		blake2bG(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
		blake2bG(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
		blake2bG(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
		blake2bG(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
		blake2bG(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
}

func blake2bG(v *[16]uint64, a, b, c, d int, x, y uint64) {
	v[a] = v[a] + v[b] + x
	v[d] = bits.RotateLeft64(v[d]^v[a], -32)
	v[c] = v[c] + v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -24)
	v[a] = v[a] + v[b] + y
	v[d] = bits.RotateLeft64(v[d]^v[a], -16)
	v[c] = v[c] + v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -63)
}
