package events

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeStore struct {
	mu       sync.Mutex
	events   []Event
	listArgs []listArgs
	pruneArg time.Time
	pruneOut int64
	pruneErr error
	listErr  error
}

type listArgs struct {
	walletID string
	after    int64
	limit    int
}

func (f *fakeStore) ListEventsAfter(_ context.Context, walletID string, after int64, limit int) ([]Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listArgs = append(f.listArgs, listArgs{walletID: walletID, after: after, limit: limit})
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []Event
	for _, ev := range f.events {
		if ev.WalletID == walletID && ev.ID > after {
			out = append(out, ev)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeStore) DeleteEventsBefore(_ context.Context, before time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneArg = before
	return f.pruneOut, f.pruneErr
}

type fakeSubscriber struct {
	mu      sync.Mutex
	calls   int
	err     error
	channel chan struct{}
}

func (f *fakeSubscriber) Subscribe(ctx context.Context) (<-chan struct{}, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	ch := make(chan struct{}, 1)
	if f.channel != nil {
		ch = f.channel
	}
	go func() {
		<-ctx.Done()
		select {
		case <-ch:
		default:
		}
		close(ch)
	}()
	return ch, nil
}

func testEvent(id int64, walletID string) Event {
	return Event{
		ID:        id,
		WalletID:  walletID,
		AgentID:   "ag_1",
		Type:      "lease.signed",
		Payload:   json.RawMessage(`{"lease_id":"ls_1"}`),
		CreatedAt: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}
}

func TestListReturnsCursorPageAndRequestsOneExtraRow(t *testing.T) {
	store := &fakeStore{events: []Event{
		testEvent(2, "w_1"),
		testEvent(3, "w_1"),
		testEvent(4, "w_1"),
		testEvent(5, "w_2"),
	}}
	svc, err := NewService(store, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := svc.List(context.Background(), "w_1", 1, 2)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(page.Events) != 2 || page.Events[0].ID != 2 || page.Events[1].ID != 3 {
		t.Fatalf("events = %+v, want ids 2,3", page.Events)
	}
	if page.NextCursor != 3 || !page.HasMore {
		t.Fatalf("page cursor=%d has_more=%v, want 3,true", page.NextCursor, page.HasMore)
	}
	if len(store.listArgs) != 1 {
		t.Fatalf("store calls = %d", len(store.listArgs))
	}
	got := store.listArgs[0]
	if got.walletID != "w_1" || got.after != 1 || got.limit != 3 {
		t.Fatalf("store args = %+v, want wallet w_1 after 1 limit 3 (limit+1)", got)
	}
}

func TestListExhaustedPageKeepsCursor(t *testing.T) {
	store := &fakeStore{events: []Event{testEvent(10, "w_1")}}
	svc, err := NewService(store, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := svc.List(context.Background(), "w_1", 10, 50)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(page.Events) != 0 || page.NextCursor != 10 || page.HasMore {
		t.Fatalf("page = %+v, want empty with cursor 10 has_more=false", page)
	}
}

func TestListDefaultLimitAndValidation(t *testing.T) {
	store := &fakeStore{}
	svc, err := NewService(store, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := svc.List(context.Background(), "w_1", 0, 0)
	if err != nil {
		t.Fatalf("List default limit: %v", err)
	}
	if page.NextCursor != 0 || len(page.Events) != 0 {
		t.Fatalf("page = %+v", page)
	}
	if got := store.listArgs[0]; got.limit != DefaultLimit+1 {
		t.Fatalf("store limit = %d, want %d", got.limit, DefaultLimit+1)
	}
	if _, err := svc.List(context.Background(), "", 0, 10); !errors.Is(err, ErrInvalidWallet) {
		t.Fatalf("empty wallet error = %v, want ErrInvalidWallet", err)
	}
	if _, err := svc.List(context.Background(), "w_1", -1, 10); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("negative cursor error = %v, want ErrInvalidCursor", err)
	}
	if _, err := svc.List(context.Background(), "w_1", 0, MaxLimit+1); !errors.Is(err, ErrInvalidLimit) {
		t.Fatalf("too large limit error = %v, want ErrInvalidLimit", err)
	}
	if _, err := svc.List(context.Background(), "w_1", 0, -1); !errors.Is(err, ErrInvalidLimit) {
		t.Fatalf("negative limit error = %v, want ErrInvalidLimit", err)
	}
}

func TestListPropagatesStoreError(t *testing.T) {
	boom := errors.New("boom")
	svc, err := NewService(&fakeStore{listErr: boom}, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.List(context.Background(), "w_1", 0, 10); !errors.Is(err, boom) {
		t.Fatalf("List error = %v, want boom", err)
	}
}

func TestNewServiceValidatesAndNormalizesDefaults(t *testing.T) {
	if _, err := NewService(nil, nil, Config{}); err == nil {
		t.Fatal("NewService accepted nil store")
	}
	svc, err := NewService(&fakeStore{}, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if svc.PollInterval() != DefaultPollInterval {
		t.Fatalf("PollInterval = %s, want %s", svc.PollInterval(), DefaultPollInterval)
	}
	if svc.HeartbeatInterval() != DefaultHeartbeatInterval {
		t.Fatalf("HeartbeatInterval = %s, want %s", svc.HeartbeatInterval(), DefaultHeartbeatInterval)
	}
}

func TestSubscribeEnforcesMaxConcurrentStreamsAndReleasesOnClose(t *testing.T) {
	ch := make(chan struct{})
	sub := &fakeSubscriber{channel: ch}
	svc, err := NewService(&fakeStore{}, sub, Config{MaxConcurrentStreams: 1})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	first, err := svc.Subscribe(ctx, "ag_1")
	if err != nil {
		t.Fatalf("first Subscribe: %v", err)
	}
	if _, err := svc.Subscribe(context.Background(), "ag_1"); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("second Subscribe error = %v, want ErrTooManyStreams", err)
	}
	cancel()
	select {
	case _, ok := <-first:
		if ok {
			t.Fatal("received unexpected notification after channel close")
		}
	case <-time.After(time.Second):
		t.Fatal("subscription channel did not close")
	}
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := svc.Subscribe(context.Background(), "ag_1"); err == nil {
			break
		} else if !errors.Is(err, ErrTooManyStreams) {
			t.Fatalf("Subscribe after release error = %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("stream slot was not released")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSubscribePerAgentCapAndBlankOwner(t *testing.T) {
	svc, err := NewService(&fakeStore{}, &fakeSubscriber{}, Config{
		MaxConcurrentStreams:         4,
		MaxConcurrentStreamsPerAgent: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Subscribe(context.Background(), "  "); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("blank owner error = %v, want ErrInvalidInput", err)
	}
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	if _, err := svc.Subscribe(ctxA, "ag_a"); err != nil {
		t.Fatalf("first ag_a Subscribe: %v", err)
	}
	if _, err := svc.Subscribe(context.Background(), "ag_a"); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("second ag_a Subscribe error = %v, want ErrTooManyStreams", err)
	}
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	if _, err := svc.Subscribe(ctxB, "ag_b"); err != nil {
		t.Fatalf("ag_b Subscribe error = %v, want success", err)
	}
	cancelA()
	deadline := time.Now().Add(time.Second)
	for {
		got, err := svc.Subscribe(ctxB, "ag_a")
		if err == nil {
			_ = got
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ag_a slot not released: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSubscribeSignalsCoalesce(t *testing.T) {
	ch := make(chan struct{}, 4)
	sub := &fakeSubscriber{channel: ch}
	svc, err := NewService(&fakeStore{}, sub, Config{MaxConcurrentStreams: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, err := svc.Subscribe(ctx, "ag_1")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	ch <- struct{}{}
	select {
	case _, ok := <-out:
		if !ok {
			t.Fatal("notification channel closed unexpectedly")
		}
	case <-time.After(time.Second):
		t.Fatal("notification not forwarded")
	}
}

func TestSubscribeWithoutSubscriberFails(t *testing.T) {
	svc, err := NewService(&fakeStore{}, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Subscribe(context.Background(), "ag_1"); !errors.Is(err, ErrNoSubscriber) {
		t.Fatalf("Subscribe error = %v, want ErrNoSubscriber", err)
	}
}

func TestSubscribePropagatesSubscriberErrorAndReleasesSlot(t *testing.T) {
	boom := errors.New("listen down")
	sub := &fakeSubscriber{err: boom}
	svc, err := NewService(&fakeStore{}, sub, Config{MaxConcurrentStreams: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Subscribe(context.Background(), "ag_1"); !errors.Is(err, boom) {
		t.Fatalf("Subscribe error = %v, want boom", err)
	}
	sub.mu.Lock()
	sub.err = nil
	sub.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := svc.Subscribe(ctx, "ag_1"); err != nil {
		t.Fatalf("Subscribe after error = %v, want success (slot released)", err)
	}
}

func TestPruneDelegatesAndValidates(t *testing.T) {
	store := &fakeStore{pruneOut: 7}
	svc, err := NewService(store, nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	n, err := svc.Prune(context.Background(), before)
	if err != nil || n != 7 {
		t.Fatalf("Prune = %d err=%v, want 7 nil", n, err)
	}
	if !store.pruneArg.Equal(before) {
		t.Fatalf("prune before = %s, want %s", store.pruneArg, before)
	}
	if _, err := svc.Prune(context.Background(), time.Time{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero prune time error = %v, want ErrInvalidInput", err)
	}
}

func TestRetentionConstantIsSevenDays(t *testing.T) {
	if Retention != 7*24*time.Hour {
		t.Fatalf("Retention = %s, want 168h", Retention)
	}
	if NotifyChannel != "events_new" {
		t.Fatalf("NotifyChannel = %q", NotifyChannel)
	}
}
