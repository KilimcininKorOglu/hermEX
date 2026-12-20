package mobilepush

import (
	"context"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/observability"
)

// Store is the directory surface required by the mobile push dispatcher worker.
type Store interface {
	ResolveEffectiveMobilePushConfig(domainID int64) (directory.MobilePushConfig, error)
	GetMobilePushDevice(id int64) (directory.MobilePushDevice, bool, error)
	ListDueMobilePushDeliveries(now int64, limit int) ([]directory.MobilePushDelivery, error)
	MarkMobilePushDelivered(deliveryID, deviceID int64, httpStatus int, preview string, now int64) error
	MarkMobilePushRetry(deliveryID, deviceID int64, attempts, httpStatus int, nextAttempt int64, errMsg, preview string, now int64) error
	MarkMobilePushFailed(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error
	MarkMobilePushDeadToken(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error
	RecordMobilePushTestDelivery(dev directory.MobilePushDevice, status string, httpStatus int, preview, errMsg string, now int64) error
	PruneMobilePushDeliveries(beforeCreatedAt int64) (int64, error)
	GetMobilePushSummary(domainID int64, since int64) (directory.MobilePushSummary, error)
	TryLock(ctx context.Context, name string) (release func(), ok bool, err error)
}

// DispatchReport summarizes one sweep of the mobile push outbox.
type DispatchReport struct {
	Processed  int `json:"processed"`
	Delivered  int `json:"delivered"`
	Retried    int `json:"retried"`
	Failed     int `json:"failed"`
	DeadTokens int `json:"dead_tokens"`
}

var retrySchedule = []time.Duration{
	15 * time.Second,
	60 * time.Second,
	5 * time.Minute,
	15 * time.Minute,
	60 * time.Minute,
}

// RetryDelay calculates the next retry delay with optional Retry-After override.
func RetryDelay(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return clampRetry(retryAfter)
	}
	idx := max(attempt-1, 0)
	if idx >= len(retrySchedule) {
		idx = len(retrySchedule) - 1
	}
	return retrySchedule[idx]
}

// Dispatcher sends queued and synthetic mobile push notifications across APNs, FCM, and UnifiedPush.
type Dispatcher struct {
	store       Store
	hostname    string
	vapidSecret []byte
	logger      *logging.Logger
	apnsCache   *APNsTokenCache
	fcmCache    *FCMTokenCache

	mu     sync.Mutex
	cancel context.CancelFunc
	doneCh chan struct{}
}

// NewDispatcher builds a Dispatcher backed by store.
func NewDispatcher(store Store, hostname string, vapidSecret []byte, logger *logging.Logger) *Dispatcher {
	return &Dispatcher{
		store:       store,
		hostname:    hostname,
		vapidSecret: vapidSecret,
		logger:      logger,
		apnsCache:   NewAPNsTokenCache(),
		fcmCache:    NewFCMTokenCache(),
	}
}

// SendTest dispatches an immediate wakeup test push to dev and persists its result.
func (d *Dispatcher) SendTest(ctx context.Context, dev directory.MobilePushDevice, now int64) (SendResult, error) {
	if now <= 0 {
		now = time.Now().Unix()
	}
	cfg, err := d.store.ResolveEffectiveMobilePushConfig(dev.DomainID)
	if err != nil {
		return SendResult{}, err
	}
	deliv := directory.MobilePushDelivery{
		DeviceID:       dev.ID,
		DomainID:       dev.DomainID,
		Username:       dev.Username,
		Provider:       dev.Provider,
		EventType:      directory.MobilePushEventTest,
		Mailbox:        "INBOX",
		CoalescedCount: 1,
	}
	res := d.sendOne(ctx, cfg, dev, deliv, time.Unix(now, 0))
	status := outcomeToStatus(res.Outcome)
	if rerr := d.store.RecordMobilePushTestDelivery(dev, status, res.HTTPStatus, res.Preview, res.ErrMsg, now); rerr != nil {
		return res, rerr
	}
	d.recordMetrics(dev.Provider, res.Outcome)
	return res, nil
}

// DispatchDue drains up to limit due deliveries using concurrency workers.
func (d *Dispatcher) DispatchDue(ctx context.Context, limit, concurrency int, now int64) (DispatchReport, error) {
	if now <= 0 {
		now = time.Now().Unix()
	}
	items, err := d.store.ListDueMobilePushDeliveries(now, limit)
	if err != nil || len(items) == 0 {
		return DispatchReport{}, err
	}
	workers := max(min(concurrency, len(items)), 1)
	jobs := make(chan directory.MobilePushDelivery, len(items))
	for i := range items {
		jobs <- items[i]
	}
	close(jobs)

	var mu sync.Mutex
	var rep DispatchReport
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for deliv := range jobs {
				if ctx.Err() != nil {
					return
				}
				outcome := d.processOne(ctx, deliv, now)
				mu.Lock()
				rep.Processed++
				addReportOutcome(&rep, outcome)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return rep, nil
}

func addReportOutcome(rep *DispatchReport, outcome SendOutcome) {
	switch outcome {
	case OutcomeDelivered:
		rep.Delivered++
	case OutcomeRetry:
		rep.Retried++
	case OutcomeDeadToken:
		rep.DeadTokens++
	default:
		rep.Failed++
	}
}

func (d *Dispatcher) processOne(ctx context.Context, deliv directory.MobilePushDelivery, now int64) SendOutcome {
	dev, found, err := d.store.GetMobilePushDevice(deliv.DeviceID)
	if err != nil || !found || !dev.Active {
		d.logPersistErr("failed", d.store.MarkMobilePushFailed(deliv.ID, deliv.DeviceID, deliv.Attempts+1, 0, "device inactive or removed", "", now))
		return OutcomeFailed
	}
	cfg, err := d.store.ResolveEffectiveMobilePushConfig(deliv.DomainID)
	if err != nil || !cfg.Enabled {
		d.logPersistErr("failed", d.store.MarkMobilePushFailed(deliv.ID, deliv.DeviceID, deliv.Attempts+1, 0, "mobile push disabled", "", now))
		return OutcomeFailed
	}
	res := d.sendOne(ctx, cfg, dev, deliv, time.Unix(now, 0))
	nextAttemptNum := deliv.Attempts + 1
	d.persistOutcome(cfg, deliv, res, nextAttemptNum, now)
	d.recordMetrics(dev.Provider, res.Outcome)
	return res.Outcome
}

func (d *Dispatcher) persistOutcome(cfg directory.MobilePushConfig, deliv directory.MobilePushDelivery, res SendResult, attempt int, now int64) {
	switch res.Outcome {
	case OutcomeDelivered:
		d.logPersistErr("delivered", d.store.MarkMobilePushDelivered(deliv.ID, deliv.DeviceID, res.HTTPStatus, res.Preview, now))
	case OutcomeDeadToken:
		d.logPersistErr("dead_token", d.store.MarkMobilePushDeadToken(deliv.ID, deliv.DeviceID, attempt, res.HTTPStatus, res.ErrMsg, res.Preview, now))
	case OutcomeRetry:
		if attempt >= max(cfg.MaxAttempts, 1) {
			d.logPersistErr("failed", d.store.MarkMobilePushFailed(deliv.ID, deliv.DeviceID, attempt, res.HTTPStatus, res.ErrMsg, res.Preview, now))
			return
		}
		nextAt := now + int64(RetryDelay(attempt, res.RetryAfter).Seconds())
		d.logPersistErr("retry", d.store.MarkMobilePushRetry(deliv.ID, deliv.DeviceID, attempt, res.HTTPStatus, nextAt, res.ErrMsg, res.Preview, now))
	default:
		d.logPersistErr("failed", d.store.MarkMobilePushFailed(deliv.ID, deliv.DeviceID, attempt, res.HTTPStatus, res.ErrMsg, res.Preview, now))
	}
}

func (d *Dispatcher) logPersistErr(kind string, err error) {
	if err != nil && d.logger != nil {
		d.logger.Warn(logging.Notify, "mobile_push.persist.fail", logging.Fields{"kind": kind, "err": err.Error()})
	}
}

func (d *Dispatcher) sendOne(
	ctx context.Context,
	cfg directory.MobilePushConfig,
	dev directory.MobilePushDevice,
	deliv directory.MobilePushDelivery,
	now time.Time,
) SendResult {
	switch dev.Provider {
	case directory.MobilePushProviderAPNs:
		return SendAPNs(ctx, cfg, dev, deliv, d.apnsCache, now)
	case directory.MobilePushProviderFCM:
		return SendFCM(ctx, cfg, dev, deliv, d.fcmCache, now)
	case directory.MobilePushProviderUnifiedPush:
		return SendUnifiedPush(ctx, cfg, dev, deliv, d.hostname, d.vapidSecret, now)
	default:
		return SendResult{Outcome: OutcomeFailed, ErrMsg: "unsupported mobile push provider"}
	}
}

func outcomeToStatus(o SendOutcome) string {
	switch o {
	case OutcomeDelivered:
		return directory.MobilePushDeliveryDelivered
	case OutcomeDeadToken:
		return directory.MobilePushDeliveryDeadToken
	case OutcomeRetry:
		return directory.MobilePushDeliveryRetry
	default:
		return directory.MobilePushDeliveryFailed
	}
}

func (d *Dispatcher) recordMetrics(provider string, outcome SendOutcome) {
	observability.RecordMobilePushDelivery(provider, string(outcome))
	if outcome == OutcomeDeadToken {
		observability.RecordMobilePushDeadToken(provider)
	}
}

// WorkerComponent runs the cluster-locked mobile push dispatcher loop until shutdown.
func (d *Dispatcher) WorkerComponent(wakeCh <-chan struct{}) lifecycle.Component {
	return lifecycle.Func{
		StartFn:    func() error { return d.runWorker(wakeCh) },
		ShutdownFn: d.stopWorker,
	}
}

func (d *Dispatcher) runWorker(wakeCh <-chan struct{}) error {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.mu.Lock()
	d.cancel = cancel
	d.doneCh = done
	d.mu.Unlock()
	defer close(done)

	dispatchTick := time.NewTicker(2 * time.Second)
	pruneTick := time.NewTicker(time.Hour)
	defer dispatchTick.Stop()
	defer pruneTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wakeCh:
			d.sweepLocked(ctx)
		case <-dispatchTick.C:
			d.sweepLocked(ctx)
		case <-pruneTick.C:
			d.pruneLocked(ctx)
		}
	}
}

func (d *Dispatcher) stopWorker(ctx context.Context) error {
	d.mu.Lock()
	cancel := d.cancel
	done := d.doneCh
	d.mu.Unlock()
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

func (d *Dispatcher) sweepLocked(ctx context.Context) {
	release, ok, err := d.store.TryLock(ctx, directory.LockMobilePushDispatch)
	if err != nil || !ok {
		return
	}
	defer release()
	now := time.Now().Unix()
	if _, derr := d.DispatchDue(ctx, 50, 4, now); derr != nil && d.logger != nil {
		d.logger.Warn(logging.Notify, "mobile_push.dispatch.fail", logging.Fields{"err": derr.Error()})
	}
	if sum, serr := d.store.GetMobilePushSummary(0, now-86400); serr == nil {
		observability.SetMobilePushGauges(sum.ActiveDevices, sum.PendingDeliveries)
	}
}

func (d *Dispatcher) pruneLocked(ctx context.Context) {
	release, ok, err := d.store.TryLock(ctx, directory.LockMobilePushPrune)
	if err != nil || !ok {
		return
	}
	defer release()
	cfg, cerr := d.store.ResolveEffectiveMobilePushConfig(0)
	if cerr != nil {
		return
	}
	cutoff := time.Now().Add(-time.Duration(max(cfg.DeliveryRetentionDays, 1)) * 24 * time.Hour).Unix()
	if _, perr := d.store.PruneMobilePushDeliveries(cutoff); perr != nil && d.logger != nil {
		d.logger.Warn(logging.Notify, "mobile_push.prune.fail", logging.Fields{"err": perr.Error()})
	}
}
