package server

import (
	"context"
	"io"
	"leasecanvas/internal/journal"
	"leasecanvas/internal/pools"
	"leasecanvas/internal/wire"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }
func testConfig(dir string) Config {
	return Config{ServerID: "s", Listen: "127.0.0.1:0", JournalPath: filepath.Join(dir, "leases.lcj"), OfferSeconds: 10, SweepMilliseconds: 10, Pools: pools.Config{Generation: 1, Pools: []pools.PoolConfig{{ID: "p", Family: pools.IPv4, Subnet: "10.0.0.0/24", Start: "10.0.0.10", End: "10.0.0.20", DefaultLease: 60, MinimumLease: 10, MaximumLease: 100}}}}
}
func TestLifecycleAndRestart(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := testConfig(t.TempDir())
	s, _, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	d := wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: 1, ClientID: "a", BindingID: "eth0"}
	offer, err := s.Handle(d, wireAddr())
	if err != nil || offer.Type != wire.Offer {
		t.Fatalf("offer=%#v err=%v", offer, err)
	}
	r := d
	r.Type = wire.Request
	r.Requested = offer.Assigned
	r.OfferToken = offer.OfferToken
	ack, err := s.Handle(r, wireAddr())
	if err != nil || ack.Type != wire.Ack {
		t.Fatalf("ack=%#v err=%v", ack, err)
	}
	s.Close()
	s2, scan, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if len(scan.Events) != 2 {
		t.Fatalf("events=%d", len(scan.Events))
	}
	if l, ok := s2.Store().ByIdentity("4:a:eth0"); !ok || l.Resource != ack.Assigned {
		t.Fatalf("lease=%#v ok=%t", l, ok)
	}
}
func wireAddr() netip.Addr { return netip.MustParseAddr("127.0.0.1") }

func TestJournalFailureDoesNotPublishOffer(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := testConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()
	s.SetJournalFault(journal.FaultBeforeSync)
	d := wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: 1, ClientID: "a", BindingID: "eth0"}
	reply, err := s.Handle(d, wireAddr())
	if err != nil {
		t.Fatal(err)
	}
	if reply.Type != wire.Nak {
		t.Fatalf("reply=%#v", reply)
	}
	if _, ok := s.Store().ByIdentity("4:a:eth0"); ok {
		t.Fatal("failed offer reached memory")
	}
}
func TestUDPExchange(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := testConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u, err := Listen(ctx, cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	defer s.Close()
	d := wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: 9, ClientID: "udp", BindingID: "eth0"}
	raw, _ := d.MarshalBinary()
	conn, err := net.Dial("udp", u.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write(raw)
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := wire.Unmarshal(buf[:n])
	if err != nil || reply.Type != wire.Offer {
		t.Fatalf("reply=%#v err=%v", reply, err)
	}
}

func TestSnapshotAndOfflineReplay(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := testConfig(t.TempDir())
	s, _, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	d := wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: 1, ClientID: "a", BindingID: "eth0"}
	offer, _ := s.Handle(d, wireAddr())
	r := d
	r.Type = wire.Request
	r.Requested = offer.Assigned
	r.OfferToken = offer.OfferToken
	_, _ = s.Handle(r, wireAddr())
	snapshot := s.Snapshot()
	path := filepath.Join(t.TempDir(), "state.lcs")
	if _, err := s.SaveSnapshot(path); err != nil {
		t.Fatal(err)
	}
	s.Close()
	result, err := ReplayOffline(cfg.Pools, &snapshot, nil, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Leases.Leases) != 1 || len(result.Pools.Used) != 1 {
		t.Fatalf("result=%#v", result)
	}
}

// TestRestartRebuildsFreeIndexAndReusesReleasedSlot drives the service so that
// a middle slot is released, then restarts from the journal. The rebuilt free
// index must hand the released slot to a later client (visibility) and must
// agree with the durable claim set (consistency).
func TestRestartRebuildsFreeIndexAndReusesReleasedSlot(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := testConfig(t.TempDir())
	s, _, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// Allocate and activate four distinct clients, filling the low range.
	assigned := map[string]string{}
	for i := 0; i < 4; i++ {
		cid := "c" + string(rune('a'+i))
		id := "4:" + cid + ":eth0"
		d := wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: uint32(i + 1), ClientID: cid, BindingID: "eth0"}
		offer, err := s.Handle(d, wireAddr())
		if err != nil || offer.Type != wire.Offer {
			t.Fatalf("discover %s: %#v %v", cid, offer, err)
		}
		r := d
		r.Type = wire.Request
		r.Requested = offer.Assigned
		r.OfferToken = offer.OfferToken
		if ack, err := s.Handle(r, wireAddr()); err != nil || ack.Type != wire.Ack {
			t.Fatalf("request %s: %#v %v", cid, ack, err)
		}
		assigned[id] = offer.Assigned
	}
	// Release the second client's address; it must become free again.
	victim := assigned["4:cb:eth0"]
	rel := wire.Message{Type: wire.Release, Family: wire.IPv4, TransactionID: 99, ClientID: "cb", BindingID: "eth0", Requested: victim}
	if ack, err := s.Handle(rel, wireAddr()); err != nil || ack.Type != wire.Ack {
		t.Fatalf("release: %#v %v", ack, err)
	}
	s.Close()

	s2, scan, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if len(scan.Events) == 0 {
		t.Fatal("journal not replayed")
	}
	if _, ok := s2.Pools().Owner("p", victim); ok {
		t.Fatalf("released address %s still claimed after restart", victim)
	}
	// A fresh identity must eventually receive the freed slot as the fair
	// cursor sweeps the pool.
	got := ""
	for i := 0; i < 12 && got == ""; i++ {
		cid := "fresh" + string(rune('a'+i))
		d := wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: uint32(200 + i), ClientID: cid, BindingID: "eth0"}
		offer, err := s2.Handle(d, wireAddr())
		if err != nil {
			t.Fatal(err)
		}
		if offer.Assigned == victim {
			got = victim
		}
	}
	if got != victim {
		t.Fatalf("released slot %s was not reused after restart", victim)
	}
}
