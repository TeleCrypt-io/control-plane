package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type failingBody struct {
	reader   io.Reader
	readErr  error
	closeErr error
}

func (b *failingBody) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	return b.reader.Read(p)
}

func (b *failingBody) Close() error { return b.closeErr }

func TestResponseErrorKeepsPayloadPrivate(t *testing.T) {
	readErr := errors.New("read failed")
	closeErr := errors.New("close failed")
	body, gotRead, gotClose := ReadAndClose(&failingBody{
		reader:   strings.NewReader("secret=token"),
		readErr:  readErr,
		closeErr: closeErr,
	})
	err := NewResponseError("upstream", http.StatusBadGateway, body, gotRead, gotClose)
	if !errors.Is(err, readErr) || !errors.Is(err, closeErr) {
		t.Fatalf("missing wrapped causes: %v", err)
	}
	if strings.Contains(err.Error(), "secret=token") || !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected Error(): %v", err)
	}
}

func TestDecodeRejectsTrailingAndOversized(t *testing.T) {
	var out map[string]any
	if err := Decode(strings.NewReader(`{"ok":true}`), &out); err != nil || out["ok"] != true {
		t.Fatalf("Decode valid = %v, %v", out, err)
	}
	if err := Decode(strings.NewReader(`{"ok":true} {"extra":1}`), &out); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("expected ErrTrailingData, got %v", err)
	}
	if err := DecodeLimit(strings.NewReader(`{"pad":"`+strings.Repeat("a", 64)+`"}`), &out, 16); err == nil {
		t.Fatal("expected size-limit error")
	}
}

func TestNewClientDisablesProxyAndRedirects(t *testing.T) {
	c := NewClient(5*time.Second, "test")
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("unexpected transport: %T proxyEnabled=%v", c.Transport, tr.Proxy != nil)
	}
	if err := c.CheckRedirect(nil, nil); err == nil || !strings.Contains(err.Error(), "redirects are disabled") {
		t.Fatalf("unexpected CheckRedirect: %v", err)
	}
}

func TestWithFileLockSerializesAndHonorsContext(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "controlplane.lock")
	if err := os.WriteFile(lockPath, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var overlap atomic.Bool

	done1 := make(chan error, 1)
	go func() {
		done1 <- WithFileLock(context.Background(), lockPath, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	// Second caller with short deadline times out cleanly while lock is held.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := WithFileLock(ctx, lockPath, func() error {
		overlap.Store(true)
		return nil
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded while locked, got %v", err)
	}
	if overlap.Load() {
		t.Fatal("second caller entered critical section while locked")
	}

	// Once released, another caller acquires immediately.
	close(release)
	if err := <-done1; err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	ran := false
	if err := WithFileLock(context.Background(), lockPath, func() error {
		ran = true
		return nil
	}); err != nil || !ran {
		t.Fatalf("post-release lock failed: err=%v ran=%v", err, ran)
	}
}
