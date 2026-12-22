package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/internal/approval"
)

// TestInt_RecoveryCodesStoreLifecycle is the CI-gated real-SQL test for the
// AUTH-X approval store methods: user+passkey+recovery hashes in one tx,
// active lookup, atomic single-use consumption + replacement passkey insert,
// revocation of unused codes on regeneration, and audit rows (no code
// hashes/plaintext in audit payloads).
func TestInt_RecoveryCodesStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := fmt.Sprintf("rec_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	store := NewStore(pool)
	userID := "u_" + suffix
	cred1 := webauthn.Credential{
		ID: []byte("cred1-" + suffix), PublicKey: []byte("pub1"),
	}
	hashes := make([][]byte, 0, 3)
	for i := 0; i < 3; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("code-%s-%d", suffix, i)))
		hashes = append(hashes, append([]byte(nil), sum[:]...))
	}
	if err := store.CreateUserWithPasskey(ctx, userID, cred1, hashes, now); err != nil {
		t.Fatalf("CreateUserWithPasskey: %v", err)
	}
	var rows int
	var storedPlain int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE code_hash = $1)
		FROM recovery_codes WHERE user_id = $2`, []byte("code-"+suffix+"-0"), userID).Scan(&rows, &storedPlain); err != nil {
		t.Fatal(err)
	}
	if rows != 3 || storedPlain != 0 {
		t.Fatalf("recovery rows = %d plaintext-like = %d, want 3/0", rows, storedPlain)
	}
	rc, err := store.LookupActiveRecoveryCodeByHash(ctx, hashes[0])
	if err != nil || rc.UserID != userID || rc.ID <= 0 {
		t.Fatalf("LookupActiveRecoveryCodeByHash = %+v err=%v", rc, err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, []byte("missing")); !errors.Is(err, approval.ErrRecoveryCodeInvalid) {
		t.Fatalf("unknown hash err = %v, want ErrRecoveryCodeInvalid", err)
	}
	// Consume one code + add a replacement passkey atomically.
	cred2 := webauthn.Credential{ID: []byte("cred2-" + suffix), PublicKey: []byte("pub2")}
	if err := store.ConsumeRecoveryCodeAndAddPasskey(ctx, userID, rc.ID, cred2, now); err != nil {
		t.Fatalf("ConsumeRecoveryCodeAndAddPasskey: %v", err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, hashes[0]); !errors.Is(err, approval.ErrRecoveryCodeInvalid) {
		t.Fatalf("consumed code lookup err = %v, want invalid", err)
	}
	// A second consume of the same code fails without adding a passkey.
	cred3 := webauthn.Credential{ID: []byte("cred3-" + suffix), PublicKey: []byte("pub3")}
	if err := store.ConsumeRecoveryCodeAndAddPasskey(ctx, userID, rc.ID, cred3, now); !errors.Is(err, approval.ErrRecoveryCodeInvalid) {
		t.Fatalf("second consume err = %v, want ErrRecoveryCodeInvalid", err)
	}
	u, err := store.GetUser(ctx, userID)
	if err != nil || len(u.Credentials) != 2 {
		t.Fatalf("GetUser creds=%d err=%v, want 2", len(u.Credentials), err)
	}
	// Regeneration revokes unused old codes and adds the new ones.
	newHashes := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("newcode-%s-%d", suffix, i)))
		newHashes = append(newHashes, append([]byte(nil), sum[:]...))
	}
	if err := store.SetRecoveryCodes(ctx, userID, newHashes, now); err != nil {
		t.Fatalf("SetRecoveryCodes: %v", err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, hashes[1]); !errors.Is(err, approval.ErrRecoveryCodeInvalid) {
		t.Fatalf("old unused code after regeneration err = %v, want invalid", err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, newHashes[0]); err != nil {
		t.Fatalf("new code lookup: %v", err)
	}
	// User isolation: regenerating user A never revokes user B's codes.
	userB := "u_b_" + suffix
	credB := webauthn.Credential{ID: []byte("credB-" + suffix), PublicKey: []byte("pubB")}
	bHashes := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("bcode-%s-%d", suffix, i)))
		bHashes = append(bHashes, append([]byte(nil), sum[:]...))
	}
	if err := store.CreateUserWithPasskey(ctx, userB, credB, bHashes, now); err != nil {
		t.Fatalf("CreateUserWithPasskey B: %v", err)
	}
	latestA := make([][]byte, 0, 2)
	for i := 0; i < 2; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("latestA-%s-%d", suffix, i)))
		latestA = append(latestA, append([]byte(nil), sum[:]...))
	}
	if err := store.SetRecoveryCodes(ctx, userID, latestA, now); err != nil {
		t.Fatalf("SetRecoveryCodes A again: %v", err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, latestA[0]); err != nil {
		t.Fatalf("A's latest codes should be active: %v", err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, bHashes[0]); err != nil {
		t.Fatalf("B's codes were revoked by A's regeneration: %v", err)
	}
	// Concurrent regenerations of one user: both succeed (serialized by the
	// user row lock) and exactly one 2-code set is active afterwards.
	raceSetA := [][]byte{}
	raceSetB := [][]byte{}
	for i := 0; i < 2; i++ {
		sumA := sha256.Sum256([]byte(fmt.Sprintf("raceA-%s-%d", suffix, i)))
		sumB := sha256.Sum256([]byte(fmt.Sprintf("raceB-%s-%d", suffix, i)))
		raceSetA = append(raceSetA, append([]byte(nil), sumA[:]...))
		raceSetB = append(raceSetB, append([]byte(nil), sumB[:]...))
	}
	raceErrs := make(chan error, 2)
	var rwg sync.WaitGroup
	for _, set := range [][][]byte{raceSetA, raceSetB} {
		set := set
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			raceErrs <- store.SetRecoveryCodes(ctx, userID, set, now)
		}()
	}
	rwg.Wait()
	close(raceErrs)
	for err := range raceErrs {
		if err != nil {
			t.Fatalf("concurrent SetRecoveryCodes: %v", err)
		}
	}
	var active int
	if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 2 {
		t.Fatalf("active recovery codes after concurrent regeneration = %d, want exactly one 2-code set", active)
	}
	// Concurrent consumption of one code: exactly one winner and one passkey.
	userC := "u_c_" + suffix
	credC := webauthn.Credential{ID: []byte("credC-" + suffix), PublicKey: []byte("pubC")}
	cHashes := [][]byte{}
	for i := 0; i < 2; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("ccode-%s-%d", suffix, i)))
		cHashes = append(cHashes, append([]byte(nil), sum[:]...))
	}
	if err := store.CreateUserWithPasskey(ctx, userC, credC, cHashes, now); err != nil {
		t.Fatalf("CreateUserWithPasskey C: %v", err)
	}
	rcC, err := store.LookupActiveRecoveryCodeByHash(ctx, cHashes[0])
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		cred := webauthn.Credential{ID: []byte(fmt.Sprintf("credc2-%s-%d", suffix, i)), PublicKey: []byte("pubc2")}
		wg.Add(1)
		go func(c webauthn.Credential) {
			defer wg.Done()
			errs <- store.ConsumeRecoveryCodeAndAddPasskey(ctx, userC, rcC.ID, c, now)
		}(cred)
	}
	wg.Wait()
	close(errs)
	winners, losers := 0, 0
	for err := range errs {
		if err == nil {
			winners++
		} else if errors.Is(err, approval.ErrRecoveryCodeInvalid) {
			losers++
		} else {
			t.Fatalf("concurrent consume err = %v", err)
		}
	}
	if winners != 1 || losers != 1 {
		t.Fatalf("concurrent consume winners=%d losers=%d, want 1/1", winners, losers)
	}
	uC, err := store.GetUser(ctx, userC)
	if err != nil || len(uC.Credentials) != 2 {
		t.Fatalf("user C credentials after concurrent consume = %d err=%v, want original + 1 winner", len(uC.Credentials), err)
	}

	// Audit rows exist with user_id and no code material in result/digest.
	var actions []string
	rowsQ, err := pool.Query(ctx, `SELECT action, COALESCE(result,''), COALESCE(encode(params_digest,'hex'),'')
		FROM audit_log WHERE user_id = $1 ORDER BY id`, userID)
	if err != nil {
		t.Fatal(err)
	}
	defer rowsQ.Close()
	for rowsQ.Next() {
		var action, result, digest string
		if err := rowsQ.Scan(&action, &result, &digest); err != nil {
			t.Fatal(err)
		}
		if digest != "" {
			t.Fatalf("recovery audit row %s has params_digest %q, want empty", action, digest)
		}
		actions = append(actions, action+":"+result)
	}
	if len(actions) < 3 {
		t.Fatalf("audit actions = %v, want passkey_registered + passkey_recovered + recovery_codes_issued", actions)
	}
	want := map[string]bool{
		"user.passkey_registered:recovery_codes_issued": true,
		"user.passkey_recovered:passkey_added":          true,
		"user.recovery_codes_issued:issued":             true,
	}
	for _, a := range actions {
		delete(want, a)
	}
	if len(want) != 0 {
		t.Fatalf("missing audit actions %v (got %v)", want, actions)
	}
}
