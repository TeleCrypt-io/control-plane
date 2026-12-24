package httpx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

const lockRetryInterval = 20 * time.Millisecond

// WithFileLock serializes cross-process lifecycle mutations between colocated Cashier and
// Janitor containers using advisory flock(2) on a shared read-only bind-mounted lock file.
// When path is empty, fn runs directly (unit tests).
func WithFileLock(ctx context.Context, path string, fn func() error) error {
	if path == "" {
		return fn()
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("lifecycle lock open %s: %w", path, err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()

	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			return fmt.Errorf("lifecycle lock flock %s: %w", path, err)
		}
		timer := time.NewTimer(lockRetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("lifecycle lock wait %s: %w", path, ctx.Err())
		case <-timer.C:
		}
	}
	return fn()
}
