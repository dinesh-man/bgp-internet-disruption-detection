package detector

import "math/bits"

// bitset holds one yes/no answer per peer in a single bit: 616 peers fit in ten
// 64-bit words (80 bytes). Counting is one CPU instruction per word.
type bitset []uint64

func words(n int) int { return (n + 63) / 64 }

func (b bitset) set(i int)      { b[i/64] |= 1 << (i % 64) }
func (b bitset) clear(i int)    { b[i/64] &^= 1 << (i % 64) }
func (b bitset) has(i int) bool { return b[i/64]&(1<<(i%64)) != 0 }

// andCount returns how many bits are set in both b and mask.
func (b bitset) andCount(mask bitset) int {
	n := 0
	for i, w := range b {
		n += bits.OnesCount64(w & mask[i])
	}
	return n
}
