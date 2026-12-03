package cli

import (
	"errors"
	"slices"
	"testing"

	"github.com/kardianos/service"
)

// recordingService records lifecycle calls in order. Its methods never touch
// the host.
type recordingService struct {
	service.Service
	calls   *[]string
	stopErr error
}

func (s recordingService) Stop() error {
	*s.calls = append(*s.calls, "stop")
	return s.stopErr
}

func (s recordingService) Start() error {
	*s.calls = append(*s.calls, "start")
	return nil
}

// transactionalService is a recordingService that restarts through
// RestartWith, as the Merlin service does.
type transactionalService struct {
	recordingService
}

func (s transactionalService) RestartWith(between func() error) error {
	*s.calls = append(*s.calls, "lock")
	defer func() { *s.calls = append(*s.calls, "unlock") }()
	if err := s.Stop(); err != nil {
		return err
	}
	if err := between(); err != nil {
		return err
	}
	return s.Start()
}

func TestRestartServiceRunsCleanupInsideRestartWith(t *testing.T) {
	for _, restart := range []struct {
		name string
		fn   func(service.Service, func()) bool
	}{
		{"restart", restartService},
		{"upgrade", restartServiceAfterUpgrade},
	} {
		t.Run(restart.name, func(t *testing.T) {
			var calls []string
			s := transactionalService{recordingService{calls: &calls}}
			if !restart.fn(s, func() { calls = append(calls, "cleanup") }) {
				t.Fatal("restart reported failure")
			}
			want := []string{"lock", "stop", "cleanup", "start", "unlock"}
			if !slices.Equal(calls, want) {
				t.Errorf("calls = %v, want %v", calls, want)
			}
		})
	}
}

func TestRestartServiceWithoutRestartWithKeepsTaskOrder(t *testing.T) {
	var calls []string
	s := recordingService{calls: &calls}
	if !restartService(s, func() { calls = append(calls, "cleanup") }) {
		t.Fatal("restart reported failure")
	}
	if want := []string{"stop", "cleanup", "start"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

// A failed stop aborts ctrld restart but not an upgrade, which must still
// start the replaced binary. Both match the behavior before RestartWith.
func TestRestartServiceStopFailure(t *testing.T) {
	stopErr := errors.New("stop failed")

	var calls []string
	s := recordingService{calls: &calls, stopErr: stopErr}
	if restartService(s, func() { calls = append(calls, "cleanup") }) {
		t.Error("restart reported success after a failed stop")
	}
	if want := []string{"stop"}; !slices.Equal(calls, want) {
		t.Errorf("restart calls = %v, want %v", calls, want)
	}

	calls = nil
	if !restartServiceAfterUpgrade(s, func() { calls = append(calls, "cleanup") }) {
		t.Error("upgrade restart reported failure")
	}
	if want := []string{"stop", "start"}; !slices.Equal(calls, want) {
		t.Errorf("upgrade calls = %v, want %v", calls, want)
	}
}
