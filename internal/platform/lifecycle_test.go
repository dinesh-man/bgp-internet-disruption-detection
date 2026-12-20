package platform

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRunStopsAllComponentsWhenOneFails(t *testing.T) {
	boom := errors.New("boom")
	stopped := make(chan struct{})

	err := Run(context.Background(),
		func(ctx context.Context) error {
			<-ctx.Done()
			close(stopped)
			return nil
		},
		func(context.Context) error { return boom },
	)

	if !errors.Is(err, boom) {
		t.Fatalf("Run() = %v, want %v", err, boom)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("long-running component was not stopped")
	}
}

func TestRunReturnsNilOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)

	err := Run(ctx, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})

	if err != nil {
		t.Fatalf("Run() = %v, want nil on clean shutdown", err)
	}
}
