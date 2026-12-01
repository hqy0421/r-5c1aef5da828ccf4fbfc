// Package pools owns address and delegated-prefix capacity. It deliberately
// does not own lease lifetimes: callers must commit lease and pool state in one
// higher-level transaction.
package pools

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
)

type Family string

const (
	IPv4       Family = "ipv4"
	IPv6Prefix Family = "ipv6-pd"
)

type PoolConfig struct {
	ID            string            `json:"id"`
	Family        Family            `json:"family"`
	Subnet        string            `json:"subnet"`
	Start         string            `json:"start,omitempty"`
	End           string            `json:"end,omitempty"`
	DelegatedBits int               `json:"delegated_bits,omitempty"`
	RelayCircuit  string            `json:"relay_circuit,omitempty"`
	RelayRemote   string            `json:"relay_remote,omitempty"`
	DefaultLease  int64             `json:"default_lease_seconds"`
	MinimumLease  int64             `json:"minimum_lease_seconds"`
	MaximumLease  int64             `json:"maximum_lease_seconds"`
	Reservations  map[string]string `json:"reservations,omitempty"`
	Excluded      []string          `json:"excluded,omitempty"`
}

type Config struct {
	Generation uint64       `json:"generation"`
	Pools      []PoolConfig `json:"pools"`
}

func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return Config{}, fmt.Errorf("pools: parse config: %w", err)
	}
	return cfg, nil
}

type Pool struct {
	ID            string
	Family        Family
	Subnet        netip.Prefix
	Start         netip.Addr
	End           netip.Addr
	DelegatedBits int
	RelayCircuit  string
	RelayRemote   string
	DefaultLease  int64
	MinimumLease  int64
	MaximumLease  int64
	Reservations  map[string]string
	Excluded      map[string]struct{}
}

func compilePool(c PoolConfig) (*Pool, error) {
	if strings.TrimSpace(c.ID) == "" {
		return nil, errors.New("pools: id is required")
	}
	subnet, err := netip.ParsePrefix(c.Subnet)
	if err != nil {
		return nil, fmt.Errorf("pools: pool %s subnet: %w", c.ID, err)
	}
	subnet = subnet.Masked()
	p := &Pool{ID: c.ID, Family: c.Family, Subnet: subnet, DelegatedBits: c.DelegatedBits, RelayCircuit: strings.TrimSpace(c.RelayCircuit), RelayRemote: strings.TrimSpace(c.RelayRemote), DefaultLease: c.DefaultLease, MinimumLease: c.MinimumLease, MaximumLease: c.MaximumLease, Reservations: map[string]string{}, Excluded: map[string]struct{}{}}
	if p.DefaultLease <= 0 {
		p.DefaultLease = 3600
	}
	if p.MinimumLease <= 0 {
		p.MinimumLease = 60
	}
	if p.MaximumLease <= 0 {
		p.MaximumLease = 86400
	}
	if p.MinimumLease > p.DefaultLease || p.DefaultLease > p.MaximumLease {
		return nil, fmt.Errorf("pools: pool %s lease bounds are not ordered", p.ID)
	}
	switch p.Family {
	case IPv4:
		if !subnet.Addr().Is4() {
			return nil, fmt.Errorf("pools: pool %s ipv4 family has non-ipv4 subnet", p.ID)
		}
		if c.Start == "" || c.End == "" {
			return nil, fmt.Errorf("pools: pool %s requires start and end", p.ID)
		}
		p.Start, err = netip.ParseAddr(c.Start)
		if err != nil {
			return nil, fmt.Errorf("pools: pool %s start: %w", p.ID, err)
		}
		p.End, err = netip.ParseAddr(c.End)
		if err != nil {
			return nil, fmt.Errorf("pools: pool %s end: %w", p.ID, err)
		}
		if !subnet.Contains(p.Start) || !subnet.Contains(p.End) || p.Start.Compare(p.End) > 0 {
			return nil, fmt.Errorf("pools: pool %s range is outside subnet or reversed", p.ID)
		}
	case IPv6Prefix:
		if !subnet.Addr().Is6() || subnet.Addr().Is4In6() {
			return nil, fmt.Errorf("pools: pool %s ipv6-pd family has non-ipv6 subnet", p.ID)
		}
		if p.DelegatedBits <= subnet.Bits() || p.DelegatedBits > 128 {
			return nil, fmt.Errorf("pools: pool %s delegated bits must be larger than subnet bits", p.ID)
		}
	default:
		return nil, fmt.Errorf("pools: pool %s has unknown family %q", p.ID, p.Family)
	}
	for identity, resource := range c.Reservations {
		identity = strings.ToLower(strings.TrimSpace(identity))
		canonical, err := p.canonicalResource(resource)
		if err != nil {
			return nil, fmt.Errorf("pools: pool %s reservation for %s: %w", p.ID, identity, err)
		}
		p.Reservations[identity] = canonical
	}
	for _, resource := range c.Excluded {
		canonical, err := p.canonicalResource(resource)
		if err != nil {
			return nil, fmt.Errorf("pools: pool %s exclusion: %w", p.ID, err)
		}
		p.Excluded[canonical] = struct{}{}
	}
	return p, nil
}

func (p *Pool) canonicalResource(resource string) (string, error) {
	if p.Family == IPv4 {
		a, err := netip.ParseAddr(resource)
		if err != nil {
			return "", err
		}
		if !p.Subnet.Contains(a) || a.Compare(p.Start) < 0 || a.Compare(p.End) > 0 {
			return "", errors.New("address is outside pool range")
		}
		return a.String(), nil
	}
	prefix, err := netip.ParsePrefix(resource)
	if err != nil {
		return "", err
	}
	prefix = prefix.Masked()
	if prefix.Bits() != p.DelegatedBits || !p.Subnet.Contains(prefix.Addr()) {
		return "", errors.New("prefix is outside delegation pool or has wrong length")
	}
	return prefix.String(), nil
}

func (p *Pool) ClampLease(requested int64) int64 {
	if requested == 0 {
		return p.DefaultLease
	}
	if requested < p.MinimumLease {
		return p.MinimumLease
	}
	if requested > p.MaximumLease {
		return p.MaximumLease
	}
	return requested
}

type Snapshot struct {
	Generation uint64            `json:"generation"`
	Used       map[string]string `json:"used"`
	Cursors    map[string]string `json:"cursors"`
}

type Manager struct {
	mu         sync.RWMutex
	generation uint64
	pools      map[string]*Pool
	ordered    []*Pool
	used       map[string]string
	free       map[string]*freeIndex
	cursorOrd  map[string]uint64
}

func NewManager(cfg Config) (*Manager, error) {
	if cfg.Generation == 0 {
		cfg.Generation = 1
	}
	m := &Manager{generation: cfg.Generation, pools: map[string]*Pool{}, used: map[string]string{}, free: map[string]*freeIndex{}, cursorOrd: map[string]uint64{}}
	for _, raw := range cfg.Pools {
		p, err := compilePool(raw)
		if err != nil {
			return nil, err
		}
		if _, exists := m.pools[p.ID]; exists {
			return nil, fmt.Errorf("pools: duplicate pool %s", p.ID)
		}
		m.pools[p.ID] = p
		m.ordered = append(m.ordered, p)
	}
	if len(m.ordered) == 0 {
		return nil, errors.New("pools: at least one pool is required")
	}
	sort.Slice(m.ordered, func(i, j int) bool {
		if m.ordered[i].Subnet.Bits() != m.ordered[j].Subnet.Bits() {
			return m.ordered[i].Subnet.Bits() > m.ordered[j].Subnet.Bits()
		}
		return m.ordered[i].ID < m.ordered[j].ID
	})
	if err := m.validateReservations(); err != nil {
		return nil, err
	}
	if err := m.rebuildFreeIndexes(); err != nil {
		return nil, err
	}
	return m, nil
}

// rebuildFreeIndexes derives each pool's free-slot index from authoritative
// state: the configured range, exclusions, reservations, and the used map.
// Because the index is a pure function of durable state, a restart rebuilds
// exactly the same free set and candidate order an earlier process observed.
func (m *Manager) rebuildFreeIndexes() error {
	free := make(map[string]*freeIndex, len(m.ordered))
	for _, p := range m.ordered {
		idx := newFreeIndex(p.slotCapacity())
		for resource := range p.Excluded {
			if ord, ok := p.ordinalOf(resource); ok {
				idx.remove(ord)
			}
		}
		// Every reservation is withheld from general allocation; the owning
		// identity reaches it through the reservation fast path instead.
		for _, resource := range p.Reservations {
			if ord, ok := p.ordinalOf(resource); ok {
				idx.remove(ord)
			}
		}
		for key := range m.used {
			poolID, resource, ok := splitClaimKey(key)
			if !ok || poolID != p.ID {
				continue
			}
			if ord, ok := p.ordinalOf(resource); ok {
				idx.remove(ord)
			}
		}
		free[p.ID] = idx
	}
	m.free = free
	return nil
}

func splitClaimKey(key string) (poolID, resource string, ok bool) {
	for i := 0; i < len(key); i++ {
		if key[i] == '|' {
			return key[:i], key[i+1:], true
		}
	}
	return key, "", false
}

func (m *Manager) validateReservations() error {
	owner := map[string]string{}
	for _, p := range m.ordered {
		for identity, resource := range p.Reservations {
			key := p.ID + "|" + resource
			if prior, ok := owner[key]; ok && prior != identity {
				return fmt.Errorf("pools: %s reserved by both %s and %s", key, prior, identity)
			}
			owner[key] = identity
		}
	}
	return nil
}

func (m *Manager) Generation() uint64 { m.mu.RLock(); defer m.mu.RUnlock(); return m.generation }

func (m *Manager) Pool(id string) (*Pool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.pools[id]
	return p, ok
}

func (m *Manager) Pools() []*Pool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]*Pool(nil), m.ordered...)
}

func (m *Manager) SelectByLink(link netip.Addr, circuit, remote string, family Family) (*Pool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var candidates []*Pool
	for _, p := range m.ordered {
		if p.Family != family || !p.Subnet.Contains(link) {
			continue
		}
		if p.RelayCircuit != "" && p.RelayCircuit != circuit {
			continue
		}
		if p.RelayRemote != "" && p.RelayRemote != remote {
			continue
		}
		candidates = append(candidates, p)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("pools: no %s pool matches link %s", family, link)
	}
	bestBits := candidates[0].Subnet.Bits()
	best := candidates[:0]
	for _, p := range candidates {
		if p.Subnet.Bits() == bestBits {
			best = append(best, p)
		}
	}
	if len(best) != 1 {
		return nil, fmt.Errorf("pools: ambiguous link %s matches %d equally specific pools", link, len(best))
	}
	return best[0], nil
}

func (m *Manager) Default(family Family) (*Pool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var found *Pool
	for _, p := range m.ordered {
		if p.Family != family || p.RelayCircuit != "" || p.RelayRemote != "" {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("pools: multiple default pools for %s", family)
		}
		found = p
	}
	if found == nil {
		return nil, fmt.Errorf("pools: no default pool for %s", family)
	}
	return found, nil
}

func (m *Manager) isReservedForOther(p *Pool, identity, resource string) bool {
	identity = strings.ToLower(identity)
	for owner, reserved := range p.Reservations {
		if reserved == resource && owner != identity {
			return true
		}
	}
	return false
}

func (m *Manager) Candidate(poolID, identity, requested string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pools[poolID]
	if !ok {
		return "", fmt.Errorf("pools: unknown pool %s", poolID)
	}
	identity = strings.ToLower(strings.TrimSpace(identity))
	if reserved, ok := p.Reservations[identity]; ok {
		if _, occupied := m.used[p.ID+"|"+reserved]; !occupied {
			return reserved, nil
		}
	}
	if requested != "" {
		resource, err := p.canonicalResource(requested)
		if err == nil {
			key := p.ID + "|" + resource
			_, excluded := p.Excluded[resource]
			_, used := m.used[key]
			if !excluded && !used && !m.isReservedForOther(p, identity, resource) {
				return resource, nil
			}
		}
	}
	if p.Family == IPv4 || p.Family == IPv6Prefix {
		return m.nextFreeLocked(p, identity)
	}
	return "", fmt.Errorf("pools: pool %s has unknown family %q", p.ID, p.Family)
}

// nextFreeLocked allocates the first generally-assignable slot at or above the
// fair cursor for the pool, wrapping once to the start of the range. The free
// index jumps directly to the next free interval, so the cost is independent of
// the length of any contiguous occupied run.
func (m *Manager) nextFreeLocked(p *Pool, identity string) (string, error) {
	idx := m.free[p.ID]
	if idx == nil {
		return "", fmt.Errorf("pools: pool %s has no free index", p.ID)
	}
	start := m.cursorOrd[p.ID]
	if start >= idx.capacity {
		start = 0
	}
	if ord, ok := idx.nextFrom(start); ok {
		return m.claimOrdinalLocked(p, idx, identity, ord)
	}
	if start > 0 {
		if ord, ok := idx.nextFrom(0); ok {
			return m.claimOrdinalLocked(p, idx, identity, ord)
		}
	}
	return "", fmt.Errorf("pools: pool %s is exhausted", p.ID)
}

func (m *Manager) claimOrdinalLocked(p *Pool, idx *freeIndex, identity string, ord uint64) (string, error) {
	resource, ok := p.resourceAt(ord)
	if !ok {
		return "", fmt.Errorf("pools: pool %s ordinal %d is not addressable", p.ID, ord)
	}
	// The index withholds excluded, reserved and used slots, so a hit is
	// assignable. Keep the guard as a defensive consistency check: if the
	// index and used map ever disagree, repair and retry rather than hand out
	// a slot that is actually occupied.
	if _, used := m.used[p.ID+"|"+resource]; used || !p.generalAllocatable(resource) {
		idx.remove(ord)
		return m.nextFreeLocked(p, identity)
	}
	// Advance the fair cursor just past the issued slot so the next caller
	// starts higher in the range, spreading allocations across the pool.
	m.cursorOrd[p.ID] = ord + 1
	return resource, nil
}

func prefixStep(bits int) uint8 { return uint8(128 - bits) }

func addPrefix(addr netip.Addr, bits int) netip.Addr {
	b := addr.As16()
	shift := prefixStep(bits)
	byteIndex := 15 - int(shift/8)
	bitShift := shift % 8
	carry := uint16(1 << bitShift)
	for i := byteIndex; i >= 0 && carry > 0; i-- {
		sum := uint16(b[i]) + carry
		b[i] = byte(sum)
		carry = sum >> 8
	}
	return netip.AddrFrom16(b)
}

func (m *Manager) Claim(poolID, resource, leaseID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pools[poolID]
	if !ok {
		return fmt.Errorf("pools: unknown pool %s", poolID)
	}
	resource, err := p.canonicalResource(resource)
	if err != nil {
		return err
	}
	key := poolID + "|" + resource
	if owner, used := m.used[key]; used && owner != leaseID {
		return fmt.Errorf("pools: resource %s already belongs to %s", resource, owner)
	}
	m.used[key] = leaseID
	if idx := m.free[poolID]; idx != nil {
		if ord, ok := p.ordinalOf(resource); ok {
			idx.remove(ord)
		}
	}
	return nil
}

func (m *Manager) Release(poolID, resource, leaseID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := poolID + "|" + resource
	owner, used := m.used[key]
	if !used {
		return nil
	}
	if owner != leaseID {
		return fmt.Errorf("pools: resource %s belongs to %s, not %s", resource, owner, leaseID)
	}
	delete(m.used, key)
	// A released slot becomes visible again only if it is genuinely general:
	// exclusions stay withheld and reserved slots remain exclusive to their
	// identity's reservation fast path.
	if p := m.pools[poolID]; p != nil && p.generalAllocatable(resource) {
		if idx := m.free[poolID]; idx != nil {
			if ord, ok := p.ordinalOf(resource); ok {
				idx.add(ord)
			}
		}
	}
	return nil
}

func (m *Manager) Transfer(poolID, resource, fromLeaseID, toLeaseID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := poolID + "|" + resource
	owner, ok := m.used[key]
	if !ok {
		return fmt.Errorf("pools: resource %s is not claimed", resource)
	}
	if owner != fromLeaseID {
		return fmt.Errorf("pools: resource %s belongs to %s, not %s", resource, owner, fromLeaseID)
	}
	m.used[key] = toLeaseID
	return nil
}

func (m *Manager) Owner(poolID, resource string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.used[poolID+"|"+resource]
	return v, ok
}

func (m *Manager) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := Snapshot{Generation: m.generation, Used: map[string]string{}, Cursors: map[string]string{}}
	for k, v := range m.used {
		s.Used[k] = v
	}
	for poolID, ord := range m.cursorOrd {
		if p := m.pools[poolID]; p != nil {
			if resource, ok := p.resourceAt(ord); ok {
				s.Cursors[poolID] = resource
			}
		}
	}
	return s
}

func (m *Manager) Restore(s Snapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.Generation != m.generation {
		return fmt.Errorf("pools: snapshot generation %d does not match config generation %d", s.Generation, m.generation)
	}
	for key := range s.Used {
		parts := strings.SplitN(key, "|", 2)
		if len(parts) != 2 {
			return fmt.Errorf("pools: malformed used key %q", key)
		}
		p, ok := m.pools[parts[0]]
		if !ok {
			return fmt.Errorf("pools: snapshot references unknown pool %s", parts[0])
		}
		if _, err := p.canonicalResource(parts[1]); err != nil {
			return fmt.Errorf("pools: snapshot resource %s: %w", parts[1], err)
		}
	}
	cursors := map[string]uint64{}
	for poolID, raw := range s.Cursors {
		p, ok := m.pools[poolID]
		if !ok {
			return fmt.Errorf("pools: snapshot cursor references unknown pool %s", poolID)
		}
		ord, ok := p.ordinalOf(raw)
		if !ok {
			return fmt.Errorf("pools: snapshot cursor %q is outside pool %s", raw, poolID)
		}
		cursors[poolID] = ord
	}
	m.used = map[string]string{}
	for k, v := range s.Used {
		m.used[k] = v
	}
	m.cursorOrd = cursors
	// Rebuild the derived free index from the restored authoritative state so
	// a restored manager yields the same candidate order as the source.
	return m.rebuildFreeIndexes()
}

func (m *Manager) Capacity(poolID string) (used int, known bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.pools[poolID]
	if !ok {
		return 0, false
	}
	for key := range m.used {
		if strings.HasPrefix(key, p.ID+"|") {
			used++
		}
	}
	return used, true
}
