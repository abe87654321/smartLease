package prober

import (
	"strings"
	"testing"
)

func TestBuildPromptDeterministicAndFreshEachRound(t *testing.T) {
	seed := []byte("test-seed-for-prober")
	a, err := BuildPrompt(seed, 100, "chat")
	if err != nil {
		t.Fatalf("BuildPrompt: %v", err)
	}
	b, err := BuildPrompt(seed, 100, "chat")
	if err != nil {
		t.Fatalf("BuildPrompt again: %v", err)
	}
	if a != b {
		t.Fatal("same seed and round gave different prompts")
	}
	next, err := BuildPrompt(seed, 101, "chat")
	if err != nil {
		t.Fatalf("BuildPrompt next: %v", err)
	}
	if len(a) < 20 || len(next) < 20 {
		t.Fatalf("prompts too short: %d/%d", len(a), len(next))
	}
	if a[:20] == next[:20] {
		t.Fatalf("next round shares first 20 characters: %q", a[:20])
	}
	otherSeed, err := BuildPrompt([]byte("other-seed"), 100, "chat")
	if err != nil {
		t.Fatalf("BuildPrompt other seed: %v", err)
	}
	if otherSeed == a {
		t.Fatal("different seed gave the same prompt")
	}
	if !strings.HasPrefix(a, strings.Fields(a)[0]) {
		t.Fatal("prompt does not start with its first word")
	}
}
