package wallet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/payments"
)

type fakeStore struct {
	wallet      Wallet
	getErr      error
	topupErr    error
	topupParams []TopupParams
	topups      int
}

func (f *fakeStore) GetWalletByID(_ context.Context, walletID string) (Wallet, error) {
	if f.getErr != nil {
		return Wallet{}, f.getErr
	}
	if f.wallet.ID != walletID {
		return Wallet{}, ErrNotFound
	}
	return f.wallet, nil
}

func (f *fakeStore) TopupWallet(_ context.Context, params TopupParams) (Wallet, error) {
	f.topupParams = append(f.topupParams, params)
	if f.topupErr != nil {
		return Wallet{}, f.topupErr
	}
	f.topups++
	w := f.wallet
	bal, err := money.Parse(w.Balance, w.Currency)
	if err != nil {
		return Wallet{}, err
	}
	newBal, err := bal.Add(params.Amount)
	if err != nil {
		return Wallet{}, err
	}
	w.Balance = newBal.ValueString()
	f.wallet = w
	return w, nil
}

type countingRail struct {
	inner payments.Rail
	calls int
	err   error
}

func (r *countingRail) Name() string { return r.inner.Name() }
func (r *countingRail) Topup(ctx context.Context, req payments.TopupRequest) (payments.TopupReceipt, error) {
	r.calls++
	if r.err != nil {
		return payments.TopupReceipt{}, r.err
	}
	return r.inner.Topup(ctx, req)
}

func TestWalletAmounts(t *testing.T) {
	w := Wallet{ID: "w_1", RegionID: "cn-gd", Currency: "CNY", Balance: "31.000000", Held: "69.000000"}
	total, held, available, err := w.Amounts()
	if err != nil {
		t.Fatalf("Amounts: %v", err)
	}
	if total.Currency() != "CNY" || total.ValueString() != "100.00" ||
		held.ValueString() != "69.00" || available.ValueString() != "31.00" {
		t.Errorf("amounts = total %s, held %s, available %s", total, held, available)
	}

	zero := Wallet{Currency: "CNY", Balance: "0", Held: "0"}
	total, held, available, err = zero.Amounts()
	if err != nil {
		t.Fatalf("zero Amounts: %v", err)
	}
	if total.ValueString() != "0.00" || held.ValueString() != "0.00" || available.ValueString() != "0.00" {
		t.Errorf("zero amounts = %s/%s/%s", total, held, available)
	}

	bad := []Wallet{
		{Currency: "BAD", Balance: "1", Held: "0"},
		{Currency: "CNY", Balance: "not-money", Held: "0"},
		{Currency: "CNY", Balance: "1", Held: "1.1234567"},
	}
	for _, bw := range bad {
		if _, _, _, err := bw.Amounts(); err == nil {
			t.Errorf("Amounts(%+v) succeeded, want error", bw)
		}
	}
}

func TestServiceGet(t *testing.T) {
	store := &fakeStore{wallet: Wallet{ID: "w_1", Currency: "CNY", Balance: "10.00"}}
	rail := &countingRail{inner: payments.NewFake(nil)}
	svc, err := NewService(store, rail, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.Get(context.Background(), "w_1"); err != nil {
		t.Errorf("Get: %v", err)
	}
	if _, err := svc.Get(context.Background(), "w_other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(missing) error = %v, want ErrNotFound", err)
	}
	if _, err := svc.Get(context.Background(), ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(empty) error = %v, want ErrNotFound", err)
	}
	if rail.calls != 0 {
		t.Errorf("Get called payment rail %d times", rail.calls)
	}
}

func TestServiceTopup(t *testing.T) {
	fixed := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := &fakeStore{wallet: Wallet{ID: "w_1", UserID: "u_1", RegionID: "cn-gd", Currency: "CNY", Balance: "100.000000", Held: "0.000000"}}
	rail := &countingRail{inner: payments.NewFake(func() time.Time { return fixed })}
	svc, err := NewService(store, rail, func() time.Time { return fixed })
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	updated, err := svc.Topup(context.Background(), "w_1", "ag_1", "ag_1:key-1", money.MustParse("50.00", "CNY"))
	if err != nil {
		t.Fatalf("Topup: %v", err)
	}
	if updated.Balance != "150.00" {
		t.Errorf("updated balance = %q, want 150.00", updated.Balance)
	}
	if rail.calls != 1 {
		t.Errorf("rail calls = %d, want 1", rail.calls)
	}
	if len(store.topupParams) != 1 {
		t.Fatalf("store topup params = %+v", store.topupParams)
	}
	p := store.topupParams[0]
	if p.WalletID != "w_1" || p.AgentID != "ag_1" || p.Amount.Currency() != "CNY" ||
		p.Amount.ValueString() != "50.00" || p.Rail != "fake" ||
		!strings.HasPrefix(p.PaymentRef, "fake_") || !p.At.Equal(fixed) || p.At.Location() != time.UTC {
		t.Errorf("topup params = %+v", p)
	}
}

func TestServiceTopupRejections(t *testing.T) {
	fixed := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	newSvc := func(t *testing.T, store *fakeStore, rail *countingRail) *Service {
		t.Helper()
		svc, err := NewService(store, rail, func() time.Time { return fixed })
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	validStore := func() *fakeStore {
		return &fakeStore{wallet: Wallet{ID: "w_1", Currency: "CNY", Balance: "100.00", Held: "0.00"}}
	}

	t.Run("currency mismatch rejected before rail", func(t *testing.T) {
		store := validStore()
		rail := &countingRail{inner: payments.NewFake(nil)}
		svc := newSvc(t, store, rail)
		_, err := svc.Topup(context.Background(), "w_1", "ag_1", "k", money.MustParse("50.00", "USD"))
		if !errors.Is(err, money.ErrCurrencyMismatch) {
			t.Fatalf("error = %v, want ErrCurrencyMismatch", err)
		}
		if rail.calls != 0 || len(store.topupParams) != 0 {
			t.Errorf("mismatch reached rail (%d) or store (%d)", rail.calls, len(store.topupParams))
		}
	})

	t.Run("non-positive amount", func(t *testing.T) {
		store := validStore()
		rail := &countingRail{inner: payments.NewFake(nil)}
		svc := newSvc(t, store, rail)
		for _, amt := range []money.Amount{money.MustParse("0.00", "CNY"), money.MustParse("-1.00", "CNY")} {
			if _, err := svc.Topup(context.Background(), "w_1", "ag_1", "k", amt); !errors.Is(err, ErrInvalidAmount) {
				t.Errorf("amount %s error = %v, want ErrInvalidAmount", amt, err)
			}
		}
		if rail.calls != 0 || len(store.topupParams) != 0 {
			t.Errorf("invalid amount reached rail/store")
		}
	})

	t.Run("wallet missing", func(t *testing.T) {
		store := validStore()
		rail := &countingRail{inner: payments.NewFake(nil)}
		svc := newSvc(t, store, rail)
		if _, err := svc.Topup(context.Background(), "w_nope", "ag_1", "k", money.MustParse("1.00", "CNY")); !errors.Is(err, ErrNotFound) {
			t.Errorf("error = %v, want ErrNotFound", err)
		}
		if rail.calls != 0 {
			t.Errorf("missing wallet reached rail")
		}
	})

	t.Run("rail failure does not credit", func(t *testing.T) {
		store := validStore()
		railErr := errors.New("rail down")
		rail := &countingRail{inner: payments.NewFake(nil), err: railErr}
		svc := newSvc(t, store, rail)
		if _, err := svc.Topup(context.Background(), "w_1", "ag_1", "k", money.MustParse("1.00", "CNY")); !errors.Is(err, railErr) {
			t.Errorf("error = %v, want rail down", err)
		}
		if len(store.topupParams) != 0 {
			t.Errorf("rail failure still credited store: %+v", store.topupParams)
		}
	})

	t.Run("store failure propagates", func(t *testing.T) {
		store := validStore()
		store.topupErr = errors.New("db down")
		rail := &countingRail{inner: payments.NewFake(nil)}
		svc := newSvc(t, store, rail)
		if _, err := svc.Topup(context.Background(), "w_1", "ag_1", "k", money.MustParse("1.00", "CNY")); err == nil {
			t.Fatal("Topup succeeded on store error")
		}
	})
}

func TestNewServiceValidation(t *testing.T) {
	store := &fakeStore{}
	rail := payments.NewFake(nil)
	if _, err := NewService(nil, rail, nil); err == nil {
		t.Error("NewService(nil store) succeeded")
	}
	if _, err := NewService(store, nil, nil); err == nil {
		t.Error("NewService(nil rail) succeeded")
	}
}
