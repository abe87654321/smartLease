package perf

import (
	"testing"
	"time"
)

// B5-15 gate: the model-check gate is ignored while RequireModelCheck is
// false; when true, a missing/failed/stale check hides the offer and a fresh
// pass keeps it ranked.
func TestModelCheckGateIgnoredWhenNotRequired(t *testing.T) {
	base := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	samples := steadySamples("pd_a", 80, 1000)
	mk := func(require, done, pass bool, at time.Time) Board {
		in := boardInput(makeOffer("a", "A", "1.00", samples, true))
		in.Now = base
		in.Settings.RequireModelCheck = require
		d := &in.Offers[0].Deployments[0]
		d.ModelCheckDone = done
		d.ModelCheckPass = pass
		d.ModelCheckAt = at
		return BuildBoard(in)
	}
	// Gate off: missing or failed checks never hide the offer.
	if b := mk(false, false, false, time.Time{}); b.Offers[0].State != "ranked" {
		t.Fatalf("gate off with no check state=%q, want ranked", b.Offers[0].State)
	}
	if b := mk(false, true, false, base); b.Offers[0].State != "ranked" {
		t.Fatalf("gate off with failed check state=%q, want ranked", b.Offers[0].State)
	}
	// Gate on: missing, failed and stale checks are model_check_failed.
	if b := mk(true, false, false, time.Time{}); b.Offers[0].State != "model_check_failed" {
		t.Fatalf("gate on missing check state=%q, want model_check_failed", b.Offers[0].State)
	}
	if b := mk(true, true, false, base); b.Offers[0].State != "model_check_failed" {
		t.Fatalf("gate on failed check state=%q, want model_check_failed", b.Offers[0].State)
	}
	if b := mk(true, true, true, base.Add(-49*time.Hour)); b.Offers[0].State != "model_check_failed" {
		t.Fatalf("gate on stale check state=%q, want model_check_failed", b.Offers[0].State)
	}
	if b := mk(true, true, true, base.Add(-47*time.Hour)); b.Offers[0].State != "ranked" {
		t.Fatalf("gate on fresh pass state=%q, want ranked", b.Offers[0].State)
	}
}
