package notifyd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const (
	defaultBusPollInterval = 250 * time.Millisecond
	busPruneInterval       = time.Minute
	busRetentionWindow     = 5 * time.Minute
	busPublishBuffer       = 1024
	busFetchBatchLimit     = 256
)

// EventBus persists and tails wake events across multiple notify instances.
type EventBus interface {
	InsertNotifyEvent(ev directory.NotifyEventRow) error
	MaxNotifyEventID() (uint64, error)
	ListNotifyEventsAfter(afterID uint64, limit int) ([]directory.NotifyEventRow, error)
	PruneNotifyEvents(beforeCreatedAt int64) error
	TryLock(ctx context.Context, name string) (release func(), ok bool, err error)
}

type busState struct {
	bus          EventBus
	origin       string
	pubCh        chan Event
	pollInterval time.Duration
	cancelMu     sync.Mutex
	cancel       context.CancelFunc
	doneCh       chan struct{}
}

func newBusState(bus EventBus) *busState {
	return &busState{
		bus:          bus,
		origin:       newOriginID(),
		pubCh:        make(chan Event, busPublishBuffer),
		pollInterval: defaultBusPollInterval,
	}
}

func newOriginID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return hex.EncodeToString(raw[:])
	}
	return fmt.Sprintf("node-%d", time.Now().UnixNano())
}

// WithBus attaches a MariaDB-backed EventBus for cross-node SSE fan-out.
func (s *Server) WithBus(bus EventBus) *Server {
	if bus == nil {
		s.bus = nil
		return s
	}
	s.bus = newBusState(bus)
	return s
}

// SetBusPollInterval overrides the tail interval on an attached EventBus (for tests).
func (s *Server) SetBusPollInterval(d time.Duration) {
	if s.bus != nil && d > 0 {
		s.bus.pollInterval = d
	}
}

func (s *Server) enqueueBus(ev Event) {
	if s.bus == nil {
		return
	}
	select {
	case s.bus.pubCh <- ev:
	default:
		if s.logger != nil {
			s.logger.Warn(logging.Notify, "bus.publish.dropped", logging.Fields{"mailbox": ev.Mailbox})
		}
	}
}

// BusComponent returns a lifecycle.Component driving async publish, tail, and prune.
func (s *Server) BusComponent() lifecycle.Component {
	return lifecycle.Func{
		StartFn:    s.runBus,
		ShutdownFn: s.stopBus,
	}
}

func (s *Server) runBus() error {
	if s.bus == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.bus.cancelMu.Lock()
	s.bus.cancel = cancel
	s.bus.doneCh = done
	s.bus.cancelMu.Unlock()
	defer close(done)

	lastID := s.initialBusCursor()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.busWriteLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		s.busTailLoop(ctx, lastID)
	}()
	wg.Wait()
	return nil
}

func (s *Server) stopBus(ctx context.Context) error {
	if s.bus == nil {
		return nil
	}
	s.bus.cancelMu.Lock()
	cancel := s.bus.cancel
	done := s.bus.doneCh
	s.bus.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) initialBusCursor() uint64 {
	maxID, err := s.bus.bus.MaxNotifyEventID()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Notify, "bus.cursor.fail", logging.Fields{"err": err.Error()})
		}
		return 0
	}
	return maxID
}

func (s *Server) busWriteLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.bus.pubCh:
			row := directory.NotifyEventRow{
				Mailbox:   ev.Mailbox,
				Op:        ev.Op,
				CN:        ev.CN,
				Mid:       ev.Mid,
				Origin:    s.bus.origin,
				CreatedAt: time.Now().Unix(),
			}
			if err := s.bus.bus.InsertNotifyEvent(row); err != nil && s.logger != nil {
				s.logger.Warn(logging.Notify, "bus.insert.fail", logging.Fields{"err": err.Error()})
			}
		}
	}
}

func (s *Server) busTailLoop(ctx context.Context, lastID uint64) {
	pollTick := time.NewTicker(s.bus.pollInterval)
	pruneTick := time.NewTicker(busPruneInterval)
	defer pollTick.Stop()
	defer pruneTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pollTick.C:
			lastID = s.pollBusOnce(lastID)
		case <-pruneTick.C:
			s.pruneBusOnce(ctx)
		}
	}
}

func (s *Server) pollBusOnce(lastID uint64) uint64 {
	rows, err := s.bus.bus.ListNotifyEventsAfter(lastID, busFetchBatchLimit)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Notify, "bus.poll.fail", logging.Fields{"err": err.Error()})
		}
		return lastID
	}
	for i := range rows {
		r := rows[i]
		if r.ID > lastID {
			lastID = r.ID
		}
		if r.Origin == s.bus.origin {
			continue
		}
		s.broadcast(Event{Mailbox: r.Mailbox, Op: r.Op, CN: r.CN, Mid: r.Mid})
	}
	return lastID
}

func (s *Server) pruneBusOnce(ctx context.Context) {
	release, ok, err := s.bus.bus.TryLock(ctx, directory.LockNotifyPrune)
	if err != nil || !ok {
		return
	}
	defer release()
	cutoff := time.Now().Add(-busRetentionWindow).Unix()
	if pErr := s.bus.bus.PruneNotifyEvents(cutoff); pErr != nil && s.logger != nil {
		s.logger.Warn(logging.Notify, "bus.prune.fail", logging.Fields{"err": pErr.Error()})
	}
}
