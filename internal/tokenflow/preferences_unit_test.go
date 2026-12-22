package tokenflow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestOfferRankText(t *testing.T) {
	board := map[string]any{
		"offers": []map[string]any{
			{"offer_id": "of_a", "state": "ranked", "ranks": map[string]int{"answer_time": 1}},
			{"offer_id": "of_b", "state": "ranked", "ranks": map[string]int{"answer_time": 1}},
			{"offer_id": "of_c", "state": "ranked", "ranks": map[string]int{"answer_time": 3}},
			{"offer_id": "of_m", "state": "measuring", "ranks": map[string]int{}},
			{"offer_id": "of_x", "state": "unavailable", "ranks": map[string]int{}},
		},
	}
	raw, err := json.Marshal(board)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		offer string
		want  string
	}{
		{"of_a", "tied for first with 1 others"},
		{"of_b", "tied for first with 1 others"},
		{"of_c", "ranked 3 of 3"},
		{"of_m", "still being measured"},
		{"of_x", "not ranked"},
		{"of_missing", "not ranked"},
		{"", "not ranked"},
	}
	for _, tc := range cases {
		if got := offerRankText(raw, tc.offer); got != tc.want {
			t.Errorf("offerRankText(%q) = %q, want %q", tc.offer, got, tc.want)
		}
	}
	if got := offerRankText([]byte("not json"), "of_a"); got != "not ranked" {
		t.Errorf("corrupt board = %q, want not ranked", got)
	}
}

func TestPreferenceValidationBeforeDB(t *testing.T) {
	svc := &Service{}
	base := SetPreferenceInput{
		ContractID: "ct_1", AgentID: "ag_1", WalletID: "w_1",
		Mode: "auto", ExpectedVersion: 0,
	}
	cases := []struct {
		name string
		in   SetPreferenceInput
	}{
		{"missing ids", SetPreferenceInput{Mode: "auto"}},
		{"bad mode", func() SetPreferenceInput { v := base; v.Mode = "default"; return v }()},
		{"pinned without offer", func() SetPreferenceInput { v := base; v.Mode = "pinned"; return v }()},
		{"auto with offer", func() SetPreferenceInput { v := base; v.OfferID = "of_x"; return v }()},
		{"bad fallback", func() SetPreferenceInput { v := base; v.Fallback = "retry"; return v }()},
		{"bad request type", func() SetPreferenceInput { v := base; v.RequestType = "audio"; return v }()},
		{"negative version", func() SetPreferenceInput { v := base; v.ExpectedVersion = -1; return v }()},
		{"note too long", func() SetPreferenceInput { v := base; v.Note = strings.Repeat("x", 301); return v }()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.SetRoutePreference(context.Background(), tc.in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput before any DB access", err)
			}
		})
	}
	// 300 characters accepted by validation (reaches DB access; nil db panics
	// is not desirable, so only verify the boundary through the pure helper
	// path is not available here — the length check above pins 301 rejected).
}
