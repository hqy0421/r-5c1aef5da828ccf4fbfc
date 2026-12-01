package pools

import (
	"encoding/binary"
	"math"
	"net/netip"
	"sort"
)

// freeIndex is a per-pool index of allocatable slots. Slots are numbered in
// ordinal space: ordinal 0 is the first resource of the configured range and
// capacity is the number of resources in the range. The index stores the free
// set as sorted, disjoint, merged intervals so allocation never walks across a
// contiguous occupied run: a run of claimed resources is represented by the gap
// between two intervals, independently of how long that run is.
//
// The index is intentionally derivable state. It is rebuilt from the pool
// configuration (range, reservations, exclusions) plus the authoritative used
// map on construction and on Restore, so a restart or snapshot restore always
// reproduces exactly the same candidate order.
type freeIndex struct {
	capacity uint64
	slots    []slotInterval // sorted by lo, disjoint, non-adjacent
}

type slotInterval struct {
	lo uint64
	hi uint64 // inclusive
}

func newFreeIndex(capacity uint64) *freeIndex {
	f := &freeIndex{capacity: capacity}
	if capacity > 0 {
		f.slots = []slotInterval{{lo: 0, hi: capacity - 1}}
	}
	return f
}

// nextFrom returns the smallest free ordinal >= ord. The bool is false when no
// free slot exists at or above ord.
func (f *freeIndex) nextFrom(ord uint64) (uint64, bool) {
	i := sort.Search(len(f.slots), func(i int) bool { return f.slots[i].hi >= ord })
	if i >= len(f.slots) {
		return 0, false
	}
	if f.slots[i].lo > ord {
		return f.slots[i].lo, true
	}
	return ord, true
}

// contains reports whether ord is currently free.
func (f *freeIndex) contains(ord uint64) bool {
	i := sort.Search(len(f.slots), func(i int) bool { return f.slots[i].hi >= ord })
	return i < len(f.slots) && f.slots[i].lo <= ord
}

// freeCount returns the number of free slots, saturating at math.MaxUint64.
func (f *freeIndex) freeCount() uint64 {
	var total uint64
	for _, s := range f.slots {
		if s.hi == math.MaxUint64 {
			return math.MaxUint64
		}
		n := s.hi - s.lo + 1
		if total+n < total {
			return math.MaxUint64
		}
		total += n
	}
	return total
}

// remove takes ord out of the free set. It reports whether ord was free.
func (f *freeIndex) remove(ord uint64) bool {
	i := sort.Search(len(f.slots), func(i int) bool { return f.slots[i].hi >= ord })
	if i >= len(f.slots) || f.slots[i].lo > ord {
		return false
	}
	s := f.slots[i]
	switch {
	case s.lo == ord && s.hi == ord:
		f.slots = append(f.slots[:i], f.slots[i+1:]...)
	case s.lo == ord:
		f.slots[i].lo = ord + 1
	case s.hi == ord:
		f.slots[i].hi = ord - 1
	default:
		// Split the interval around the removed ordinal.
		f.slots[i].hi = ord - 1
		f.slots = append(f.slots, slotInterval{})
		copy(f.slots[i+2:], f.slots[i+1:])
		f.slots[i+1] = slotInterval{lo: ord + 1, hi: s.hi}
	}
	return true
}

// add returns an ordinal to the free set, merging adjacent intervals.
func (f *freeIndex) add(ord uint64) {
	i := sort.Search(len(f.slots), func(i int) bool { return f.slots[i].lo > ord })
	leftTouch := i > 0 && f.slots[i-1].hi != math.MaxUint64 && f.slots[i-1].hi+1 == ord
	rightTouch := i < len(f.slots) && ord != math.MaxUint64 && ord+1 == f.slots[i].lo
	switch {
	case leftTouch && rightTouch:
		f.slots[i-1].hi = f.slots[i].hi
		f.slots = append(f.slots[:i], f.slots[i+1:]...)
	case leftTouch:
		f.slots[i-1].hi = ord
	case rightTouch:
		f.slots[i].lo = ord
	default:
		f.slots = append(f.slots, slotInterval{})
		copy(f.slots[i+1:], f.slots[i:])
		f.slots[i] = slotInterval{lo: ord, hi: ord}
	}
}

// --- ordinal conversion helpers -------------------------------------------

// slotCapacity returns the number of resources in the pool's configured range.
// Address space larger than uint64 is clamped: such a pool cannot be exhausted
// by any reachable number of leases, and ordinals above the clamp are simply
// never issued.
func (p *Pool) slotCapacity() uint64 {
	if p.Family == IPv4 {
		return ipv4Value(p.End) - ipv4Value(p.Start) + 1
	}
	delta := p.DelegatedBits - p.Subnet.Bits()
	if delta <= 0 {
		return 0
	}
	if delta > 63 {
		return math.MaxUint64
	}
	return uint64(1) << uint(delta)
}

// ordinalOf maps a canonical resource string to its slot ordinal.
func (p *Pool) ordinalOf(resource string) (uint64, bool) {
	if p.Family == IPv4 {
		a, err := netip.ParseAddr(resource)
		if err != nil || !a.Is4() {
			return 0, false
		}
		v, start, end := ipv4Value(a), ipv4Value(p.Start), ipv4Value(p.End)
		if v < start || v > end {
			return 0, false
		}
		return v - start, true
	}
	prefix, err := netip.ParsePrefix(resource)
	if err != nil {
		return 0, false
	}
	prefix = prefix.Masked()
	if prefix.Bits() != p.DelegatedBits {
		return 0, false
	}
	return p.pdOrdinal(prefix.Addr())
}

// resourceAt maps a slot ordinal back to its canonical resource string.
func (p *Pool) resourceAt(ord uint64) (string, bool) {
	if p.Family == IPv4 {
		base, end := ipv4Value(p.Start), ipv4Value(p.End)
		if ord > end-base {
			return "", false
		}
		v := base + ord
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String(), true
	}
	hi, lo := shlU128(0, ord, uint(128-p.DelegatedBits))
	bHi, bLo := addrWords(p.pdBase())
	rHi, rLo := addU128(bHi, bLo, hi, lo)
	a := wordsAddr(rHi, rLo)
	if !p.Subnet.Contains(a) {
		return "", false
	}
	return netip.PrefixFrom(a, p.DelegatedBits).String(), true
}

// generalAllocatable reports whether a resource may be handed to an arbitrary
// identity. Reserved resources stay exclusive to their owner even after the
// owner releases them, so Release only returns genuinely general slots to the
// free index.
func (p *Pool) generalAllocatable(resource string) bool {
	if _, excluded := p.Excluded[resource]; excluded {
		return false
	}
	for _, reserved := range p.Reservations {
		if reserved == resource {
			return false
		}
	}
	return true
}

func (p *Pool) pdBase() netip.Addr {
	return netip.PrefixFrom(p.Subnet.Addr(), p.DelegatedBits).Masked().Addr()
}

func (p *Pool) pdOrdinal(a netip.Addr) (uint64, bool) {
	if !a.Is6() || a.Is4In6() || !p.Subnet.Contains(a) {
		return 0, false
	}
	base := p.pdBase()
	if a.Less(base) {
		return 0, false
	}
	aHi, aLo := addrWords(a)
	bHi, bLo := addrWords(base)
	dHi, dLo := subU128(aHi, aLo, bHi, bLo)
	oHi, oLo := shrU128(dHi, dLo, uint(128-p.DelegatedBits))
	if oHi != 0 {
		return 0, false
	}
	return oLo, true
}

func ipv4Value(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
}

func addrWords(a netip.Addr) (hi, lo uint64) {
	b := a.As16()
	return binary.BigEndian.Uint64(b[0:8]), binary.BigEndian.Uint64(b[8:16])
}

func wordsAddr(hi, lo uint64) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], hi)
	binary.BigEndian.PutUint64(b[8:16], lo)
	return netip.AddrFrom16(b)
}

func subU128(aHi, aLo, bHi, bLo uint64) (hi, lo uint64) {
	lo = aLo - bLo
	var borrow uint64
	if aLo < bLo {
		borrow = 1
	}
	hi = aHi - bHi - borrow
	return hi, lo
}

func addU128(aHi, aLo, bHi, bLo uint64) (hi, lo uint64) {
	lo = aLo + bLo
	var carry uint64
	if lo < aLo {
		carry = 1
	}
	hi = aHi + bHi + carry
	return hi, lo
}

func shrU128(hi, lo uint64, s uint) (uint64, uint64) {
	switch {
	case s == 0:
		return hi, lo
	case s >= 128:
		return 0, 0
	case s >= 64:
		return 0, hi >> (s - 64)
	default:
		return hi >> s, (lo >> s) | (hi << (64 - s))
	}
}

func shlU128(hi, lo uint64, s uint) (uint64, uint64) {
	switch {
	case s == 0:
		return hi, lo
	case s >= 128:
		return 0, 0
	case s >= 64:
		return lo << (s - 64), 0
	default:
		return (hi << s) | (lo >> (64 - s)), lo << s
	}
}
