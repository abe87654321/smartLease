package ledger

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestComputeHash_MatchesSpecFormula(t *testing.T) {
	prev := [32]byte{1, 2, 3}
	body := json.RawMessage(`{"b":2,"a":1}`)
	ts := time.Date(2026, 12, 17, 10, 0, 0, 123456000, time.UTC)

	got, err := ComputeHash(prev, 7, "lease.signed", "ls_1", body, ts)
	if err != nil {
		t.Fatalf("ComputeHash: %v", err)
	}

	payload := `{"body":{"a":1,"b":2},"created_at":"2026-12-17T10:00:00.123456Z","kind":"lease.signed","ref_id":"ls_1"}`
	buf := make([]byte, 0, len(prev)+8+len(payload))
	buf = append(buf, prev[:]...)
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], 7)
	buf = append(buf, seqBuf[:]...)
	buf = append(buf, payload...)
	want := sha256.Sum256(buf)
	if got != want {
		t.Fatalf("hash = %x, want %x", got, want)
	}
}

func TestComputeHash_CanonicalAndNormalizedInputs(t *testing.T) {
	prev := [32]byte{9}
	ts := time.Date(2026, 12, 17, 10, 0, 0, 123456000, time.UTC)

	base, err := ComputeHash(prev, 1, "lease.signed", "ls_1", json.RawMessage(`{"b":2,"a":1}`), ts)
	if err != nil {
		t.Fatal(err)
	}

	reordered, err := ComputeHash(prev, 1, "lease.signed", "ls_1", json.RawMessage(`{ "a": 1, "b": 2 }`), ts)
	if err != nil {
		t.Fatal(err)
	}
	if reordered != base {
		t.Fatal("JCS-equivalent body produced different hash")
	}

	otherZone := time.Date(2026, 12, 17, 18, 0, 0, 123456000, time.FixedZone("CST", 8*3600))
	sameInstant, err := ComputeHash(prev, 1, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"b":2}`), otherZone)
	if err != nil {
		t.Fatal(err)
	}
	if sameInstant != base {
		t.Fatal("same instant in a different timezone produced different hash")
	}

	extraNanos, err := ComputeHash(prev, 1, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"b":2}`), ts.Add(789*time.Nanosecond))
	if err != nil {
		t.Fatal(err)
	}
	if extraNanos != base {
		t.Fatal("sub-microsecond timestamp digits should be truncated before hashing")
	}

	variants := []struct {
		name string
		prev [32]byte
		seq  int64
		kind string
		ref  string
		body json.RawMessage
		ts   time.Time
	}{
		{"prev", [32]byte{8}, 1, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"b":2}`), ts},
		{"seq", prev, 2, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"b":2}`), ts},
		{"kind", prev, 1, "lease.renewed", "ls_1", json.RawMessage(`{"a":1,"b":2}`), ts},
		{"ref", prev, 1, "lease.signed", "ls_2", json.RawMessage(`{"a":1,"b":2}`), ts},
		{"body", prev, 1, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"b":3}`), ts},
		{"time", prev, 1, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"b":2}`), ts.Add(time.Second)},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			h, err := ComputeHash(v.prev, v.seq, v.kind, v.ref, v.body, v.ts)
			if err != nil {
				t.Fatal(err)
			}
			if h == base {
				t.Fatalf("changing %s did not change hash", v.name)
			}
		})
	}
}

func TestComputeHash_RejectsInvalidInput(t *testing.T) {
	prev := [32]byte{}
	ts := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		seq  int64
		kind string
		ref  string
		body json.RawMessage
		ts   time.Time
	}{
		{"zero seq", 0, "lease.signed", "ls_1", json.RawMessage(`{}`), ts},
		{"empty kind", 1, "", "ls_1", json.RawMessage(`{}`), ts},
		{"empty ref", 1, "lease.signed", " ", json.RawMessage(`{}`), ts},
		{"empty body", 1, "lease.signed", "ls_1", nil, ts},
		{"invalid json", 1, "lease.signed", "ls_1", json.RawMessage(`{`), ts},
		{"duplicate keys", 1, "lease.signed", "ls_1", json.RawMessage(`{"a":1,"a":2}`), ts},
		{"zero time", 1, "lease.signed", "ls_1", json.RawMessage(`{}`), time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ComputeHash(prev, tc.seq, tc.kind, tc.ref, tc.body, tc.ts); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestComputeHash_SupportsHighPrecisionBodyNumbers(t *testing.T) {
	body := json.RawMessage(`{
		"fraction": 0.7,
		"precise": 0.1234567890123456,
		"near": 0.30000000000000004,
		"big": 9007199254740993,
		"int64max": 9223372036854775807,
		"small_exp": 1e-7,
		"huge_exp": 1e21,
		"max": 1.7976931348623157e308,
		"text": "<tag>&\"quote\"\\slash \u0001 \u00e9 \ud83d\ude00"
	}`)
	prev := [32]byte{7}
	ts := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	if _, err := ComputeHash(prev, 1, "lease.signed", "ls_nums", body, ts); err != nil {
		t.Fatalf("ComputeHash high-precision JSON body: %v", err)
	}
}

func TestVerifyChain_Valid(t *testing.T) {
	entries := buildTestChain(t, "cn-gd", 3)
	if err := VerifyChain(entries); err != nil {
		t.Fatalf("VerifyChain valid chain: %v", err)
	}
	if err := VerifyChain(nil); err != nil {
		t.Fatalf("VerifyChain empty chain: %v", err)
	}
	if err := VerifyRange(entries[1:], 2, entries[0].Hash); err != nil {
		t.Fatalf("VerifyRange valid subchain: %v", err)
	}
}

func TestVerifyChain_DetectsTampering(t *testing.T) {
	entries := buildTestChain(t, "cn-gd", 3)
	clone := func() []Entry {
		out := make([]Entry, len(entries))
		copy(out, entries)
		for i := range out {
			out[i].Body = append(json.RawMessage(nil), entries[i].Body...)
		}
		return out
	}

	cases := []struct {
		name   string
		mutate func([]Entry) []Entry
	}{
		{"body", func(e []Entry) []Entry {
			e[1].Body = json.RawMessage(`{"tampered":true}`)
			return e
		}},
		{"kind", func(e []Entry) []Entry {
			e[1].Kind = "lease.terminated"
			return e
		}},
		{"ref", func(e []Entry) []Entry {
			e[1].RefID = "ls_other"
			return e
		}},
		{"created_at", func(e []Entry) []Entry {
			e[1].CreatedAt = e[1].CreatedAt.Add(time.Second)
			return e
		}},
		{"hash", func(e []Entry) []Entry {
			e[1].Hash[0] ^= 0xff
			return e
		}},
		{"prev_hash", func(e []Entry) []Entry {
			e[1].PrevHash[0] ^= 0xff
			return e
		}},
		{"seq gap", func(e []Entry) []Entry {
			return []Entry{e[0], e[2]}
		}},
		{"duplicate seq", func(e []Entry) []Entry {
			return []Entry{e[0], e[1], e[1]}
		}},
		{"misordered", func(e []Entry) []Entry {
			return []Entry{e[1], e[0], e[2]}
		}},
		{"nonzero genesis prev", func(e []Entry) []Entry {
			e[0].PrevHash[0] = 1
			return e
		}},
		{"cross-region entry", func(e []Entry) []Entry {
			e[1].RegionID = "us-east"
			return e
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyChain(tc.mutate(clone())); !errors.Is(err, ErrChainBroken) {
				t.Fatalf("VerifyChain err = %v, want ErrChainBroken", err)
			}
		})
	}
}

func TestAppend_RejectsInvalidInputBeforeTxUse(t *testing.T) {
	ctx := context.Background()
	ts := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	valid := AppendInput{
		RegionID:  "cn-gd",
		Kind:      "lease.signed",
		RefID:     "ls_1",
		Body:      json.RawMessage(`{"ok":true}`),
		CreatedAt: ts,
	}
	cases := []struct {
		name   string
		mutate func(*AppendInput)
	}{
		{"region", func(in *AppendInput) { in.RegionID = "" }},
		{"kind", func(in *AppendInput) { in.Kind = "" }},
		{"ref", func(in *AppendInput) { in.RefID = "" }},
		{"body", func(in *AppendInput) { in.Body = json.RawMessage(`{`) }},
		{"time", func(in *AppendInput) { in.CreatedAt = time.Time{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := valid
			tc.mutate(&in)
			if _, err := Append(ctx, nil, in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func buildTestChain(t *testing.T, regionID string, n int) []Entry {
	t.Helper()
	out := make([]Entry, 0, n)
	prev := [32]byte{}
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		ts := base.Add(time.Duration(i) * time.Second)
		kind := "lease.signed"
		ref := "ls_" + string(rune('0'+i))
		body := json.RawMessage(`{"n":` + string(rune('0'+i)) + `}`)
		h, err := ComputeHash(prev, int64(i), kind, ref, body, ts)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Entry{
			RegionID:  regionID,
			Seq:       int64(i),
			Kind:      kind,
			RefID:     ref,
			Body:      body,
			PrevHash:  prev,
			Hash:      h,
			CreatedAt: ts,
		})
		prev = h
	}
	return out
}
