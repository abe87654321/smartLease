package butler

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestFileLockSerializesAndHonorsContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "refresh.lock")
	release1, err := acquireFileLock(context.Background(), path)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := acquireFileLock(cancelled, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled acquire error = %v, want context.Canceled", err)
	}

	got := make(chan error, 1)
	go func() {
		release2, err := acquireFileLock(context.Background(), path)
		if err != nil {
			got <- err
			return
		}
		release2()
		got <- nil
	}()
	select {
	case err := <-got:
		t.Fatalf("second acquire completed while first held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release1()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("second acquire: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second acquire did not proceed after release")
	}
}
