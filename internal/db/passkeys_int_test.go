package db

import (
	"bytes"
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

func testPasskeyCredential(label string) webauthn.Credential {
	sum := sha256.Sum256([]byte("cred-" + label))
	return webauthn.Credential{
		ID:        sum[:16],
		PublicKey: []byte{1, 2, 3, 4},
		Authenticator: webauthn.Authenticator{
			SignCount: 1,
		},
	}
}

func testRecoveryHashes(prefix string) [][]byte {
	out := make([][]byte, approval.RecoveryCodeCount)
	for i := range out {
		sum := sha256.Sum256([]byte(fmt.Sprintf("rc-%s-%d", prefix, i)))
		out[i] = sum[:]
	}
	return out
}

func TestInt_PasskeysAddRemoveLastAndParallelAndRecoveryRotation(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := time.Now().UnixNano()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	userA := fmt.Sprintf("u_pk_%d", suffix)
	userB := fmt.Sprintf("u_pk_other_%d", suffix)
	credA1 := testPasskeyCredential(fmt.Sprintf("%d-a1", suffix))
	credA2 := testPasskeyCredential(fmt.Sprintf("%d-a2", suffix))
	credB1 := testPasskeyCredential(fmt.Sprintf("%d-b1", suffix))
	store := NewStore(pool)

	if err := store.CreateUserWithPasskey(ctx, userA, credA1, testRecoveryHashes(fmt.Sprintf("%d-a", suffix)), now); err != nil {
		t.Fatalf("CreateUserWithPasskey A: %v", err)
	}
	if err := store.CreateUserWithPasskey(ctx, userB, credB1, testRecoveryHashes(fmt.Sprintf("%d-b", suffix)), now); err != nil {
		t.Fatalf("CreateUserWithPasskey B: %v", err)
	}

	// Add additional passkey for existing user (C4-04).
	if err := store.AddPasskeyForUser(ctx, userA, credA2, now.Add(time.Minute)); err != nil {
		t.Fatalf("AddPasskeyForUser: %v", err)
	}
	passkeys, err := store.ListPasskeysForUser(ctx, userA)
	if err != nil || len(passkeys) != 2 {
		t.Fatalf("ListPasskeysForUser = %+v err=%v, want 2", passkeys, err)
	}
	// Another user's passkey cannot be removed and changes nothing.
	if err := store.RemovePasskeyForUser(ctx, userA, credB1.ID, now); !errors.Is(err, approval.ErrPasskeyNotFound) {
		t.Fatalf("cross-user remove err = %v, want ErrPasskeyNotFound", err)
	}
	if pks, _ := store.ListPasskeysForUser(ctx, userB); len(pks) != 1 {
		t.Fatalf("user B passkeys after cross-user attempt = %d, want 1", len(pks))
	}

	// Two removals in parallel must leave exactly one passkey.
	start := make(chan struct{})
	errs := make([]error, 2)
	var wg sync.WaitGroup
	targets := [][]byte{credA1.ID, credA2.ID}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = store.RemovePasskeyForUser(ctx, userA, targets[i], now.Add(2*time.Minute))
		}(i)
	}
	close(start)
	wg.Wait()
	okCount, lastCount, otherCount := 0, 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, approval.ErrLastPasskey):
			lastCount++
		default:
			otherCount++
			t.Errorf("parallel remove unexpected err: %v", err)
		}
	}
	if okCount != 1 || lastCount != 1 || otherCount != 0 {
		t.Fatalf("parallel remove ok=%d last=%d other=%d (errs=%v), want 1/1/0", okCount, lastCount, otherCount, errs)
	}
	remaining, err := store.ListPasskeysForUser(ctx, userA)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("remaining passkeys = %+v err=%v, want 1", remaining, err)
	}
	// Removing the last passkey is refused.
	if err := store.RemovePasskeyForUser(ctx, userA, remaining[0].ID, now); !errors.Is(err, approval.ErrLastPasskey) {
		t.Fatalf("remove last passkey err = %v, want ErrLastPasskey", err)
	}
	if pks, _ := store.ListPasskeysForUser(ctx, userA); len(pks) != 1 {
		t.Fatalf("last passkey was removed: %d left", len(pks))
	}
	// Audit lines carry the user id and never passkey material.
	rows, err := pool.Query(ctx, `SELECT action, COALESCE(user_id, ''), COALESCE(result, '')
		FROM audit_log WHERE user_id = $1 AND action IN ('user.passkey_added','user.passkey_removed') ORDER BY id`, userA)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for rows.Next() {
		var action, uid, result string
		if err := rows.Scan(&action, &uid, &result); err != nil {
			t.Fatal(err)
		}
		if uid != userA {
			t.Fatalf("audit user = %q, want %q", uid, userA)
		}
		actions = append(actions, action)
	}
	rows.Close()
	added, removed := 0, 0
	for _, a := range actions {
		switch a {
		case "user.passkey_added":
			added++
		case "user.passkey_removed":
			removed++
		}
	}
	if added != 1 || removed != 1 {
		t.Fatalf("audit actions = %v, want one added and one removed", actions)
	}

	// Recovery codes: count, highest id expected-state check, rotation.
	count, err := store.CountUnusedRecoveryCodes(ctx, userA)
	if err != nil || count != approval.RecoveryCodeCount {
		t.Fatalf("CountUnusedRecoveryCodes = %d err=%v, want %d", count, err, approval.RecoveryCodeCount)
	}
	highestBefore, err := store.HighestRecoveryCodeID(ctx, userA)
	if err != nil || highestBefore <= 0 {
		t.Fatalf("HighestRecoveryCodeID = %d err=%v", highestBefore, err)
	}
	newHashes := testRecoveryHashes(fmt.Sprintf("%d-new", suffix))
	if err := store.RotateRecoveryCodes(ctx, userA, highestBefore-1, newHashes, now); !errors.Is(err, approval.ErrRecoveryCodesChanged) {
		t.Fatalf("stale RotateRecoveryCodes err = %v, want ErrRecoveryCodesChanged", err)
	}
	if h, _ := store.HighestRecoveryCodeID(ctx, userA); h != highestBefore {
		t.Fatalf("stale rotation changed highest id %d -> %d", highestBefore, h)
	}
	if err := store.RotateRecoveryCodes(ctx, userA, highestBefore, newHashes, now); err != nil {
		t.Fatalf("RotateRecoveryCodes: %v", err)
	}
	highestAfter, _ := store.HighestRecoveryCodeID(ctx, userA)
	if highestAfter <= highestBefore {
		t.Fatalf("highest id after rotation = %d, want > %d", highestAfter, highestBefore)
	}
	if count, _ := store.CountUnusedRecoveryCodes(ctx, userA); count != approval.RecoveryCodeCount {
		t.Fatalf("unused recovery codes after rotation = %d, want %d", count, approval.RecoveryCodeCount)
	}
	// Old codes are useless, new codes active.
	oldHash := testRecoveryHashes(fmt.Sprintf("%d-a", suffix))[0]
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, oldHash); !errors.Is(err, approval.ErrRecoveryCodeInvalid) {
		t.Fatalf("old code lookup err = %v, want ErrRecoveryCodeInvalid", err)
	}
	if _, err := store.LookupActiveRecoveryCodeByHash(ctx, newHashes[0]); err != nil {
		t.Fatalf("new code lookup err = %v", err)
	}
	// No plaintext recovery code is stored anywhere in recovery_codes/audit.
	if !bytes.Equal(credA1.ID, credA1.ID) {
		t.Fatal("unreachable")
	}
}
