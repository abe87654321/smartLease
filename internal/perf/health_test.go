package perf

import (
	"testing"
	"time"
)

func TestNextHealth(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(30 * time.Second)
	t2 := t1.Add(30 * time.Second)
	t3 := t2.Add(30 * time.Second)

	up := Health{Up: true, ChangedAt: t0, CheckedAt: t0}

	t.Run("one miss keeps up", func(t *testing.T) {
		got := NextHealth(up, false, false, false, t1)
		if !got.Up || got.Misses != 1 || got.Hits != 0 {
			t.Fatalf("after one miss = %+v, want up with misses=1", got)
		}
		if !got.ChangedAt.Equal(t0) {
			t.Fatalf("changed_at = %v, want unchanged %v", got.ChangedAt, t0)
		}
		if !got.CheckedAt.Equal(t1) {
			t.Fatalf("checked_at = %v, want %v", got.CheckedAt, t1)
		}
	})

	t.Run("two misses give down", func(t *testing.T) {
		miss1 := NextHealth(up, false, false, false, t1)
		got := NextHealth(miss1, false, false, false, t2)
		if got.Up || got.Misses != 2 || got.Hits != 0 {
			t.Fatalf("after two misses = %+v, want down with misses=2", got)
		}
		if !got.ChangedAt.Equal(t2) {
			t.Fatalf("changed_at = %v, want %v (up changed)", got.ChangedAt, t2)
		}
	})

	t.Run("two good checks recover", func(t *testing.T) {
		down := Health{Up: false, Misses: 2, ChangedAt: t0, CheckedAt: t0}
		good1 := NextHealth(down, true, false, false, t1)
		if good1.Up || good1.Hits != 1 || good1.Misses != 0 || !good1.ChangedAt.Equal(t0) {
			t.Fatalf("after one good check = %+v, want still down hits=1", good1)
		}
		good2 := NextHealth(good1, true, false, false, t2)
		if !good2.Up || good2.Hits != 2 || good2.Misses != 0 {
			t.Fatalf("after two good checks = %+v, want up hits=2", good2)
		}
		if !good2.ChangedAt.Equal(t2) {
			t.Fatalf("changed_at = %v, want %v (up changed)", good2.ChangedAt, t2)
		}
	})

	t.Run("good health with two failed chat checks is down", func(t *testing.T) {
		got := NextHealth(up, true, true, true, t1)
		if got.Up {
			t.Fatalf("good health + two failed chat checks = %+v, want down", got)
		}
		if !got.ChangedAt.Equal(t1) {
			t.Fatalf("changed_at = %v, want %v", got.ChangedAt, t1)
		}
		if got.Misses != 0 || got.Hits != 1 {
			t.Fatalf("counters = misses %d hits %d, want 0/1", got.Misses, got.Hits)
		}
	})

	t.Run("latest failed chat blocks recovery until it clears", func(t *testing.T) {
		down := Health{Up: false, Misses: 2, ChangedAt: t0, CheckedAt: t0}
		good1 := NextHealth(down, true, true, false, t1)
		good2 := NextHealth(good1, true, true, false, t2)
		if good2.Up {
			t.Fatalf("recovered while latest chat check still failed: %+v", good2)
		}
		good3 := NextHealth(good2, true, false, false, t3)
		if !good3.Up {
			t.Fatalf("did not recover after latest chat cleared and >=2 good checks: %+v", good3)
		}
		if !good3.ChangedAt.Equal(t3) {
			t.Fatalf("changed_at = %v, want %v", good3.ChangedAt, t3)
		}
	})

	t.Run("first observation starts changed_at", func(t *testing.T) {
		first := NextHealth(Health{Up: true}, false, false, false, t1)
		if !first.Up || first.Misses != 1 {
			t.Fatalf("first miss = %+v, want up", first)
		}
		if !first.ChangedAt.Equal(t1) {
			t.Fatalf("first observed changed_at = %v, want %v", first.ChangedAt, t1)
		}
		good := NextHealth(Health{Up: true}, true, false, false, t1)
		if !good.Up || good.Hits != 1 || !good.ChangedAt.Equal(t1) {
			t.Fatalf("first good = %+v, want up with changed_at set", good)
		}
	})

	t.Run("known down with zero changed_at still needs two good checks", func(t *testing.T) {
		down := Health{Up: false, Misses: 2}
		one := NextHealth(down, true, false, false, t1)
		if one.Up {
			t.Fatalf("one good check recovered a down deployment: %+v", one)
		}
		two := NextHealth(one, true, false, false, t2)
		if !two.Up {
			t.Fatalf("two good checks did not recover: %+v", two)
		}
	})

	t.Run("miss counter resets on a good check", func(t *testing.T) {
		miss := NextHealth(up, false, false, false, t1)
		good := NextHealth(miss, true, false, false, t2)
		if !good.Up || good.Misses != 0 || good.Hits != 1 {
			t.Fatalf("miss then good = %+v", good)
		}
	})
}
