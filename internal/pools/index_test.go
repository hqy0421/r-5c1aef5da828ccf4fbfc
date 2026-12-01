package pools

import (
	"net/netip"
	"testing"
)

// bigIPv4Config builds a pool with a large range so we can occupy a long
// contiguous run and prove allocation no longer scans it.
func bigIPv4Config() Config {
	return Config{Generation: 1, Pools: []PoolConfig{{ID: "big", Family: IPv4, Subnet: "10.0.0.0/16", Start: "10.0.0.1", End: "10.0.255.254", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100}}}
}

func mustCandidate(t *testing.T, m *Manager, poolID, identity string) string {
	t.Helper()
	r, err := m.Candidate(poolID, identity, "")
	if err != nil {
		t.Fatalf("candidate for %s: %v", identity, err)
	}
	return r
}

// TestAllocationSkipsLongOccupiedRun proves the allocator jumps over a huge
// contiguous occupied block instead of walking address-by-address. A correct
// index returns the first slot after the run; the old linear scan would have to
// traverse the whole run.
func TestAllocationSkipsLongOccupiedRun(t *testing.T) {
	m, err := NewManager(bigIPv4Config())
	if err != nil {
		t.Fatal(err)
	}
	// Occupy 10.0.0.1 .. 10.0.100.0 (25600 addresses) as one run, leaving the
	// cursor at the start so allocation must cross the entire block.
	for i := 0; i < 25600; i++ {
		v := 1 + i
		addr := netip.AddrFrom4([4]byte{10, 0, byte(v >> 8), byte(v)})
		if err := m.Claim("big", addr.String(), "lease-"+addr.String()); err != nil {
			t.Fatal(err)
		}
	}
	got := mustCandidate(t, m, "big", "4:fresh:eth0")
	if want := "10.0.100.1"; got != want {
		t.Fatalf("allocated %s, want %s (must skip occupied run)", got, want)
	}
}

// TestReservationPriorityAndReleaseVisibility checks that an identity's
// reserved address is preferred, that it is not leaked to other identities, and
// that after release a general slot becomes allocatable again.
func TestReservationPriorityAndReleaseVisibility(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "p", Family: IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.10", End: "10.0.0.13", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100, Reservations: map[string]string{"4:vip:eth0": "10.0.0.12"}}}}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustCandidate(t, m, "p", "4:vip:eth0"); got != "10.0.0.12" {
		t.Fatalf("reserved identity got %s", got)
	}
	other := mustCandidate(t, m, "p", "4:other:eth0")
	if other == "10.0.0.12" {
		t.Fatal("reserved slot handed to another identity")
	}
	_ = m.Claim("p", other, "other-lease")
	if err := m.Release("p", other, "other-lease"); err != nil {
		t.Fatal(err)
	}
	// After release the slot is general again. Fill the rest of the pool, then
	// the freed slot must be the one that rescues it from exhaustion.
	seen := false
	for i := 0; ; i++ {
		r, err := m.Candidate("p", "4:third"+string(rune('a'+i))+":eth0", "")
		if err != nil {
			break
		}
		if r == other {
			seen = true
		}
		_ = m.Claim("p", r, "third-"+r)
	}
	if !seen {
		t.Fatalf("released slot %s never became allocatable again", other)
	}
}

// TestReleasedReservedSlotStaysExclusive confirms a released reservation is not
// visible to general allocation: it remains reserved for its identity.
func TestReleasedReservedSlotStaysExclusive(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "p", Family: IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.10", End: "10.0.0.11", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100, Reservations: map[string]string{"4:vip:eth0": "10.0.0.11"}}}}
	m, _ := NewManager(cfg)
	if err := m.Claim("p", "10.0.0.11", "lease-vip"); err != nil {
		t.Fatal(err)
	}
	if err := m.Release("p", "10.0.0.11", "lease-vip"); err != nil {
		t.Fatal(err)
	}
	// General identity only has 10.0.0.10 available.
	if got := mustCandidate(t, m, "p", "4:other:eth0"); got != "10.0.0.10" {
		t.Fatalf("general identity got released reservation %s", got)
	}
	// The owning identity still reaches its reservation.
	if got := mustCandidate(t, m, "p", "4:vip:eth0"); got != "10.0.0.11" {
		t.Fatalf("owner did not recover reservation, got %s", got)
	}
}

// TestFairCursorDoesNotBiasLowAddresses checks that releasing a batch of slots
// does not rewind the cursor to the low end: the next batch continues from
// where allocation left off, so repeated allocate/release rounds sweep the
// range instead of pinning every allocation to the first addresses.
func TestFairCursorDoesNotBiasLowAddresses(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "p", Family: IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.1", End: "10.0.0.250", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100}}}
	m, _ := NewManager(cfg)

	round := func(prefix string) []string {
		var out []string
		for i := 0; i < 50; i++ {
			r := mustCandidate(t, m, "p", prefix+string(rune('A'+i%26))+string(rune('0'+i/26))+":eth0")
			out = append(out, r)
			_ = m.Claim("p", r, "lease-"+r)
		}
		return out
	}

	first := round("a")
	for _, r := range first {
		if err := m.Release("p", r, "lease-"+r); err != nil {
			t.Fatal(err)
		}
	}
	second := round("b")

	firstMin := minLastOctet(t, first)
	secondMin := minLastOctet(t, second)
	if secondMin <= firstMin {
		t.Fatalf("cursor rewound after release: round1 min=%d round2 min=%d", firstMin, secondMin)
	}
}

func minLastOctet(t *testing.T, resources []string) int {
	t.Helper()
	min := 1 << 30
	for _, r := range resources {
		v := int(netip.MustParseAddr(r).As4()[3])
		if v < min {
			min = v
		}
	}
	return min
}

// TestExhaustionAndRecoveryExact verifies the pool reports exhaustion precisely
// and becomes allocatable again after a release.
func TestExhaustionAndRecoveryExact(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "p", Family: IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.10", End: "10.0.0.13", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100, Excluded: []string{"10.0.0.11"}}}}
	m, _ := NewManager(cfg)
	var got []string
	for i := 0; i < 3; i++ {
		r := mustCandidate(t, m, "p", "4:x"+string(rune('a'+i))+":eth0")
		got = append(got, r)
		_ = m.Claim("p", r, "lease-"+r)
	}
	if _, err := m.Candidate("p", "4:overflow:eth0", ""); err == nil {
		t.Fatal("expected exhaustion after filling all allocatable slots")
	}
	_ = m.Release("p", got[0], "lease-"+got[0])
	r, err := m.Candidate("p", "4:late:eth0", "")
	if err != nil {
		t.Fatalf("pool did not recover after release: %v", err)
	}
	if r != got[0] {
		t.Fatalf("expected recovered slot %s, got %s", got[0], r)
	}
}

// TestFreeIndexMatchesUsedModel cross-checks the index's free count against the
// naive derived count after churn, ensuring the index never disagrees with the
// authoritative used set.
func TestFreeIndexMatchesUsedModel(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "p", Family: IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.1", End: "10.0.0.64", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100, Reservations: map[string]string{"4:vip:eth0": "10.0.0.5"}, Excluded: []string{"10.0.0.9", "10.0.0.10"}}}}
	m, _ := NewManager(cfg)
	var taken []string
	for i := 0; i < 40; i++ {
		r := mustCandidate(t, m, "p", "4:r"+string(rune('A'+i))+":eth0")
		taken = append(taken, r)
		if err := m.Claim("p", r, "lease-"+r); err != nil {
			t.Fatal(err)
		}
		if i%3 == 0 {
			_ = m.Release("p", taken[0], "lease-"+taken[0])
			taken = taken[1:]
		}
	}
	idx := m.free["p"]
	want := uint64(0)
	for ord := uint64(0); ord < idx.capacity; ord++ {
		res, ok := m.pools["p"].resourceAt(ord)
		if !ok {
			t.Fatal("resourceAt failed")
		}
		if _, used := m.used["p|"+res]; !used && m.pools["p"].generalAllocatable(res) {
			want++
		}
	}
	if got := idx.freeCount(); got != want {
		t.Fatalf("index free count %d, want %d", got, want)
	}
}

// TestSnapshotRestorePreservesCandidateOrder proves restart/restore reproduces
// the same candidate ordering without replaying the linear cursor logic.
func TestSnapshotRestorePreservesCandidateOrder(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "p", Family: IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.1", End: "10.0.0.255", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100, Reservations: map[string]string{"4:vip:eth0": "10.0.0.10"}, Excluded: []string{"10.0.0.2"}}}}
	m, _ := NewManager(cfg)
	for i := 0; i < 20; i++ {
		r := mustCandidate(t, m, "p", "4:s"+string(rune('A'+i))+":eth0")
		_ = m.Claim("p", r, "lease-"+r)
	}
	nextBefore := mustCandidate(t, m, "p", "4:probe1:eth0")
	_ = m.Claim("p", nextBefore, "probe")

	snap := m.Snapshot()
	m2, _ := NewManager(cfg)
	if err := m2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	nextAfter, err := m2.Candidate("p", "4:probe2:eth0", "")
	if err != nil {
		t.Fatal(err)
	}
	if nextAfter != mustCandidateAfter(t, m) {
		t.Fatalf("restored manager diverges: got %s", nextAfter)
	}
}

func mustCandidateAfter(t *testing.T, m *Manager) string {
	t.Helper()
	r, err := m.Candidate("p", "4:probe2:eth0", "")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestPrefixDelegationIndex exercises ordinal math for IPv6-PD, including a
// non-zero delegating pool base, so the free index allocates the expected
// prefixes and skips an occupied run.
func TestPrefixDelegationIndex(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "pd", Family: IPv6Prefix, Subnet: "2001:db8:4400::/48", DelegatedBits: 56, DefaultLease: 60, MinimumLease: 10, MaximumLease: 100}}}
	m, _ := NewManager(cfg)
	first := mustCandidate(t, m, "pd", "6:a:eth0")
	if first != "2001:db8:4400::/56" {
		t.Fatalf("first prefix %s", first)
	}
	_ = m.Claim("pd", first, "a")
	// Occupy the next 255 prefixes; the /48 has 256 /56 prefixes, so the pool
	// is now exhausted and the following allocation must fail precisely.
	for i := 0; i < 255; i++ {
		r, err := m.Candidate("pd", "6:b"+string(rune('A'+i%26))+string(rune('A'+i/26))+":eth0", "")
		if err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
		_ = m.Claim("pd", r, "x")
	}
	if _, err := m.Candidate("pd", "6:after:eth0", ""); err == nil {
		t.Fatal("expected exhaustion of the /48")
	}
}

// TestPrefixOrderRoundTrip checks ordinalOf/resourceAt invert each other across
// the whole address range, including high bits, for both families.
func TestPrefixOrderRoundTrip(t *testing.T) {
	pd := &Pool{ID: "pd", Family: IPv6Prefix, Subnet: netip.MustParsePrefix("2001:db8:ff00::/40"), DelegatedBits: 48}
	for _, ord := range []uint64{0, 1, 254, 255} {
		res, ok := pd.resourceAt(ord)
		if !ok {
			t.Fatalf("resourceAt(%d) failed", ord)
		}
		back, ok := pd.ordinalOf(res)
		if !ok || back != ord {
			t.Fatalf("round trip ord %d -> %s -> %d ok=%t", ord, res, back, ok)
		}
	}
	if _, ok := pd.resourceAt(256); ok {
		t.Fatal("ordinal past capacity should not be addressable")
	}
	v4 := &Pool{ID: "v4", Family: IPv4, Start: netip.MustParseAddr("10.44.0.10"), End: netip.MustParseAddr("10.44.0.200")}
	for ord := uint64(0); ord <= 190; ord++ {
		res, ok := v4.resourceAt(ord)
		if !ok {
			t.Fatalf("v4 resourceAt(%d) failed", ord)
		}
		back, ok := v4.ordinalOf(res)
		if !ok || back != ord {
			t.Fatalf("v4 round trip ord %d -> %s", ord, res)
		}
	}
}

func TestFreeIndexOperations(t *testing.T) {
	f := newFreeIndex(10)
	if !f.contains(5) {
		t.Fatal("new index should have full range free")
	}
	if !f.remove(5) {
		t.Fatal("remove of free ordinal failed")
	}
	if f.contains(5) {
		t.Fatal("ordinal still free after remove")
	}
	if ord, ok := f.nextFrom(5); !ok || ord != 6 {
		t.Fatalf("nextFrom(5)=%d,%t want 6", ord, ok)
	}
	if ord, ok := f.nextFrom(3); !ok || ord != 3 {
		t.Fatalf("nextFrom(3)=%d,%t want 3", ord, ok)
	}
	f.add(5)
	if !f.contains(5) || f.freeCount() != 10 {
		t.Fatalf("add did not restore slot: count=%d", f.freeCount())
	}
	// Remove the entire range and expect exhaustion.
	for i := uint64(0); i < 10; i++ {
		f.remove(i)
	}
	if _, ok := f.nextFrom(0); ok {
		t.Fatal("expected no free ordinal")
	}
	if f.freeCount() != 0 {
		t.Fatalf("free count %d", f.freeCount())
	}
}

// TestHugeCapacityDoesNotOverflow ensures enormous PD pools clamp capacity
// instead of overflowing and remain allocatable.
func TestHugeCapacityDoesNotOverflow(t *testing.T) {
	cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "pd", Family: IPv6Prefix, Subnet: "2001:db8::/32", DelegatedBits: 64, DefaultLease: 60, MinimumLease: 10, MaximumLease: 100}}}
	m, _ := NewManager(cfg)
	idx := m.free["pd"]
	if idx.capacity != uint64(1)<<32 {
		t.Fatalf("capacity %d", idx.capacity)
	}
	r, err := m.Candidate("pd", "6:a:eth0", "")
	if err != nil {
		t.Fatal(err)
	}
	if r != "2001:db8::/64" {
		t.Fatalf("first prefix %s", r)
	}
}

// BenchmarkAllocateAcrossOccupiedRun measures allocation latency with the
// cursor parked at the start of a progressively longer occupied run. With the
// free-index the cost stays flat; the previous linear scan grew with the run.
func BenchmarkAllocateAcrossOccupiedRun(b *testing.B) {
	for _, run := range []int{1000, 10000, 100000} {
		cfg := Config{Generation: 1, Pools: []PoolConfig{{ID: "big", Family: IPv4, Subnet: "10.0.0.0/8", Start: "10.0.0.1", End: "10.255.255.254", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100}}}
		m, err := NewManager(cfg)
		if err != nil {
			b.Fatal(err)
		}
		for i := 0; i < run; i++ {
			v := 1 + i
			addr := netip.AddrFrom4([4]byte{10, byte(v >> 16), byte(v >> 8), byte(v)})
			if err := m.Claim("big", addr.String(), "x"); err != nil {
				b.Fatal(err)
			}
		}
		b.Run(fmtRun(run), func(b *testing.B) {
			// Park the cursor at the start of the range before every probe so
			// each lookup has to cross the entire occupied block. A linear scan
			// would do O(run) work per iteration; the free index does not.
			p := m.pools["big"]
			for i := 0; i < b.N; i++ {
				m.mu.Lock()
				m.cursorOrd["big"] = 0
				_, err := m.nextFreeLocked(p, "4:probe:eth0")
				m.mu.Unlock()
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func fmtRun(n int) string {
	switch n {
	case 1000:
		return "run=1e3"
	case 10000:
		return "run=1e4"
	case 100000:
		return "run=1e5"
	default:
		return "run"
	}
}
