package audit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeStore struct {
	mu    sync.Mutex
	calls []ListParams
	rows  []Entry
	err   error
}

func (f *fakeStore) ListAuditEntries(ctx context.Context, p ListParams) ([]Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, p)
	if f.err != nil {
		return nil, f.err
	}
	return append([]Entry(nil), f.rows...), nil
}

func (f *fakeStore) snapshot() []ListParams {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ListParams(nil), f.calls...)
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		raw  string
		want time.Time
	}{
		{"empty defaults to 7d", "", now.Add(-7 * 24 * time.Hour)},
		{"relative minutes", "30m", now.Add(-30 * time.Minute)},
		{"relative hours", "24h", now.Add(-24 * time.Hour)},
		{"relative days", "7d", now.Add(-7 * 24 * time.Hour)},
		{"relative weeks", "2w", now.Add(-14 * 24 * time.Hour)},
		{"rfc3339 utc", "2026-12-18T10:00:00Z", time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)},
		{"rfc3339 offset normalized to utc", "2026-12-18T18:00:00+08:00", time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)},
		{"rfc3339 nanos", "2026-12-18T10:00:00.123456Z", time.Date(2026, 12, 18, 10, 0, 0, 123456000, time.UTC)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSince(tc.raw, now)
			if err != nil {
				t.Fatalf("ParseSince(%q) error: %v", tc.raw, err)
			}
			if !got.Equal(tc.want) || got.Location() != time.UTC {
				t.Fatalf("ParseSince(%q) = %s (%s), want %s UTC", tc.raw, got, got.Location(), tc.want)
			}
		})
	}
	for _, raw := range []string{"0d", "7x", "-1h", "abc", "7", "99999d", "2026-12-18"} {
		if _, err := ParseSince(raw, now); !errors.Is(err, ErrInvalidSince) {
			t.Errorf("ParseSince(%q) err = %v, want ErrInvalidSince", raw, err)
		}
	}
}

func TestServiceListValidationAndPagination(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ledgerSeq := int64(42)
	created := now.Add(-time.Hour)
	store := &fakeStore{}
	svc, err := NewService(store, Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Validation failures never touch the store.
	for _, tc := range []struct {
		name string
		q    Query
		want error
	}{
		{"blank wallet", Query{WalletID: "  "}, ErrInvalidWallet},
		{"negative cursor", Query{WalletID: "w1", AfterID: -1}, ErrInvalidCursor},
		{"limit too large", Query{WalletID: "w1", Limit: MaxLimit + 1}, ErrInvalidLimit},
		{"negative limit", Query{WalletID: "w1", Limit: -1}, ErrInvalidLimit},
		{"invalid since", Query{WalletID: "w1", Since: "bogus"}, ErrInvalidSince},
		{"invalid agent chars", Query{WalletID: "w1", AgentID: "ag/1"}, ErrInvalidAgent},
		{"too long agent", Query{WalletID: "w1", AgentID: "ag_" + string(make([]byte, 200))}, ErrInvalidAgent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.List(context.Background(), tc.q); !errors.Is(err, tc.want) {
				t.Fatalf("List err = %v, want %v", err, tc.want)
			}
		})
	}
	if calls := store.snapshot(); len(calls) != 0 {
		t.Fatalf("invalid queries reached store: %+v", calls)
	}

	// Three rows from a fetch of limit+1=3 means one page of two with more.
	store.rows = []Entry{
		{ID: 11, AgentID: "ag_1", Action: "lease.signed", ParamsDigest: []byte{0xab, 0xcd}, Result: "signed", LedgerSeq: &ledgerSeq, CreatedAt: created},
		{ID: 12, Action: "lease.created", Result: "draft", CreatedAt: created.Add(time.Minute)},
		{ID: 13, Action: "lease.ready", Result: "active", CreatedAt: created.Add(2 * time.Minute)},
	}
	page, err := svc.List(context.Background(), Query{
		WalletID: " w_1 ", Since: "7d", AgentID: " ag_1 ", AfterID: 10, Limit: 2,
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(page.Entries) != 2 || !page.HasMore || page.NextCursor != 12 {
		t.Fatalf("page = %+v", page)
	}
	if page.Entries[0].ID != 11 || page.Entries[0].Action != "lease.signed" || page.Entries[0].LedgerSeq == nil || *page.Entries[0].LedgerSeq != 42 {
		t.Fatalf("entry[0] = %+v", page.Entries[0])
	}
	calls := store.snapshot()
	if len(calls) != 1 {
		t.Fatalf("store calls = %+v", calls)
	}
	c := calls[0]
	if c.WalletID != "w_1" || c.AgentID != "ag_1" || !c.Since.Equal(now.Add(-7*24*time.Hour)) ||
		c.AfterID != 10 || c.FetchLimit != 3 {
		t.Fatalf("store params = %+v", c)
	}

	// Default limit, empty page keeps the caller's cursor, and HasMore false.
	store.rows = nil
	page, err = svc.List(context.Background(), Query{WalletID: "w_1", AfterID: 77})
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if len(page.Entries) != 0 || page.HasMore || page.NextCursor != 77 {
		t.Fatalf("empty page = %+v", page)
	}
	calls = store.snapshot()
	if got := calls[len(calls)-1]; got.AgentID != "" || got.FetchLimit != DefaultLimit+1 || !got.Since.Equal(now.Add(-DefaultSince)) {
		t.Fatalf("default store params = %+v", got)
	}

	// Store errors propagate unchanged.
	boom := errors.New("boom")
	store.err = boom
	if _, err := svc.List(context.Background(), Query{WalletID: "w_1"}); !errors.Is(err, boom) {
		t.Fatalf("store error = %v, want boom", err)
	}
}

func TestNewServiceRequiresStore(t *testing.T) {
	if _, err := NewService(nil, Config{}); err == nil {
		t.Fatal("NewService(nil) succeeded, want error")
	}
}
