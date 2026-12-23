package nodes_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/nodes"
)

func TestInt_AssignmentPushesActiveEndpointKeyHashes(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("ekpush_%d", time.Now().UnixNano())
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)

	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:                    func() time.Time { return now },
		SettleProvisioningFail: nodesSettleProvisioningFail(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_ek_" + suffix
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: "sha256:" + strings.Repeat("ab", 32),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	state, err := svc.Heartbeat(ctx, nodeID, 0)
	if err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("initial heartbeat state=%+v err=%v", state, err)
	}
	if len(state.Assignment.EndpointKeyHashes) != 0 {
		t.Fatalf("assignment before keys has hashes: %v", state.Assignment.EndpointKeyHashes)
	}

	ekeys, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	hashOf := func(plaintext string) string {
		sum := sha256.Sum256([]byte(plaintext))
		return hex.EncodeToString(sum[:])
	}
	hashesFrom := func() []string {
		t.Helper()
		st, err := svc.DesiredState(ctx, nodeID)
		if err != nil {
			t.Fatalf("DesiredState: %v", err)
		}
		if st.Assignment == nil {
			return nil
		}
		raw, _ := json.Marshal(st)
		if bytes.Contains(raw, []byte("qlk_")) {
			t.Fatalf("desired state leaked endpoint key plaintext: %s", raw)
		}
		return append([]string(nil), st.Assignment.EndpointKeyHashes...)
	}
	assertHashes := func(want ...string) {
		t.Helper()
		got := hashesFrom()
		if len(got) != len(want) {
			t.Fatalf("assignment endpoint key hashes = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("assignment endpoint key hashes = %v, want %v", got, want)
			}
		}
	}

	first, err := ekeys.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	firstHash := hashOf(first.APIKey)
	assertHashes(firstHash)

	// Rotation keeps both hashes during the overlap, then only the new one.
	now = now.Add(10 * time.Minute)
	second, err := ekeys.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("rotate CreateKey: %v", err)
	}
	secondHash := hashOf(second.APIKey)
	assertHashes(firstHash, secondHash)
	now = now.Add(endpointkeys.DefaultOverlap + time.Second)
	assertHashes(secondHash)

	// Revocation removes the hash from the next desired-state read.
	if _, err := ekeys.RevokeKey(ctx, endpointkeys.RevokeInput{
		LeaseID: leaseID, KeyID: second.Key.ID, AgentID: f.agentID, WalletID: f.walletID,
	}); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	assertHashes()

	// A lease failure transition revokes keys via the DB trigger and the
	// assignment (and its hashes) disappears.
	third, err := ekeys.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("CreateKey before failure: %v", err)
	}
	assertHashes(hashOf(third.APIKey))
	if _, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, false); err != nil {
		t.Fatalf("ReportHealthcheck fail: %v", err)
	}
	var revokedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM endpoint_keys WHERE id = $1`, third.Key.ID).Scan(&revokedAt); err != nil || revokedAt == nil {
		t.Fatalf("key revoked_at after lease failure = %v err=%v", revokedAt, err)
	}
	if got := hashesFrom(); len(got) != 0 {
		t.Fatalf("assignment after failed lease still has hashes: %v", got)
	}
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'key_id' = $1 AND payload->>'reason' = 'lease_ended'`, third.Key.ID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("lease-end revoked events = %d err=%v", events, err)
	}
}
