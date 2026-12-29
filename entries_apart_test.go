package hikkari_test

// Entries apart (v1.09, spec/v1.md): the two entries lead to two relays that
// share the key, as aezamsk2 on unl1 and cntmsk1 on aeznl2 did on 29.12.

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// apartCall is an application's call: a 160-byte packet every 20 ms on one
// association, opened again when it is closed under it, as the core opens
// one at the application's next packet.
type apartCall struct {
	opened   atomic.Int64
	answers  atomic.Int64
	repeated atomic.Int64
	last     atomic.Int64 // UnixNano of the last answer
	worst    atomic.Int64 // the longest wait between answers
}

func (c *apartCall) run(ctx context.Context, s *entriesStand) {
	var conn net.PacketConn
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	p := make([]byte, 160)
	for seq := uint64(1); ; seq++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if conn == nil {
			fresh, err := s.client.ListenPacket(ctx, M.Socksaddr{})
			if err != nil {
				continue
			}
			conn = fresh
			c.opened.Add(1)
			go c.read(fresh)
		}
		binary.BigEndian.PutUint64(p, seq)
		if _, err := conn.WriteTo(p, s.udpEcho.LocalAddr()); errors.Is(err, net.ErrClosed) {
			conn = nil
		}
	}
}

func (c *apartCall) read(conn net.PacketConn) {
	seen := map[uint64]bool{}
	b := make([]byte, 2048)
	for {
		n, _, err := conn.ReadFrom(b)
		if err != nil {
			return
		}
		if n < 8 {
			continue
		}
		if seq := binary.BigEndian.Uint64(b); seen[seq] {
			c.repeated.Add(1)
		} else {
			seen[seq] = true
		}
		now := time.Now().UnixNano()
		if last := c.last.Swap(now); last != 0 && now-last > c.worst.Load() {
			c.worst.Store(now - last)
		}
		c.answers.Add(1)
	}
}

// TestACallOfEntriesApartKeepsToOneRelay: a call goes by its own entry alone,
// so the far end hears it once from one address; when that entry goes silent
// the call goes on by the other entry within 2.5 s on a session of its own,
// and stays there when the first entry answers again.
func TestACallOfEntriesApartKeepsToOneRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newEntriesStandOf(t, ctx, [2]string{"127.0.0.1:0", "127.0.0.1:0"}, true)
	defer func() {
		if t.Failed() {
			s.log.dump(t)
		}
	}()
	time.Sleep(time.Second) // both entries answer their first pings
	call := &apartCall{}
	go call.run(ctx, s)

	time.Sleep(4 * time.Second)
	if s.hubs[0].Sessions() != 1 || s.hubs[1].Sessions() != 0 {
		t.Fatalf("a call holds %d and %d sessions on the two relays, want 1 and 0", s.hubs[0].Sessions(), s.hubs[1].Sessions())
	}
	sources, sent := s.udpEcho.seen()
	if sources != 1 || sent < 150 {
		t.Fatalf("the far end heard %d packets from %d sources before the cut, want one source", sent, sources)
	}
	if worst := time.Duration(call.worst.Load()); worst > 200*time.Millisecond {
		t.Fatalf("the call paused %v before the cut", worst)
	}

	s.entries[0].cut.Store(true)
	time.Sleep(5 * time.Second)
	if s.client.Active() != 1 {
		t.Fatalf("active entry %d 5 s after the cut, want 1", s.client.Active())
	}
	paused := time.Duration(call.worst.Load())
	quiet := time.Since(time.Unix(0, call.last.Load()))
	if quiet > 500*time.Millisecond {
		t.Fatalf("the call is still silent %v after its last answer", quiet)
	}
	s.entries[0].cut.Store(false)
	time.Sleep(3 * time.Second)

	sources, _ = s.udpEcho.seen()
	t.Logf("pause %v, %d answers, %d associations, %d sources", paused.Round(time.Millisecond), call.answers.Load(), call.opened.Load(), sources)
	if paused > 2500*time.Millisecond {
		t.Errorf("the call paused %v at the cut, want under 2.5 s", paused)
	}
	if call.opened.Load() != 2 || sources != 2 || s.hubs[1].Sessions() != 1 {
		t.Errorf("%d associations, %d sources, %d sessions on relay 1; want the call moved once and left there",
			call.opened.Load(), sources, s.hubs[1].Sessions())
	}
	if call.repeated.Load() != 0 {
		t.Errorf("%d answers came twice", call.repeated.Load())
	}
}
