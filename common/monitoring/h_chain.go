package monitoring

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// chainedTimeoutFactor scales the URL test timeouts of an outbound that dials through another
// proxy or group (such as WARP or Psiphon over a proxy): a unified-delay probe runs nested
// handshakes and two sequential requests across both hops.
const chainedTimeoutFactor = 2

var (
	// chainColdRetryWait separates the initial and retry URL test when an untested chained
	// outbound fails while its detour is working and its own tunnel reports ready.
	chainColdRetryWait = 500 * time.Millisecond
	// invalidRetestCooldown bounds how soon a failed outbound is retested when real traffic flows
	// through it or when a newly failed chained hop runs its post-settle recovery check.
	invalidRetestCooldown = 10 * time.Second
)

// isChainedOutbound reports whether out is a non-group outbound/endpoint that dials through a
// non-direct outbound or group.
func (m *OutboundMonitoring) isChainedOutbound(out adapter.Outbound) bool {
	if out == nil {
		return false
	}
	if _, isGroup := out.(adapter.OutboundGroup); isGroup {
		return false
	}
	reg := m.reg()
	if reg == nil {
		return false
	}
	for _, dependency := range out.Dependencies() {
		if dependency == "" || dependency == out.Tag() {
			continue
		}
		depState, ok := reg.outbounds[dependency]
		if !ok || depState == nil || depState.outbound == nil {
			continue
		}
		leafTag := ResolveDetour(depState.outbound, N.NetworkTCP)
		if leafState, ok := reg.outbounds[leafTag]; ok && leafState != nil && leafState.outbound != nil {
			switch leafState.outbound.Type() {
			case C.TypeDirect, C.TypeBlock:
				continue
			}
			return true
		}
		switch depState.outbound.Type() {
		case C.TypeDirect, C.TypeBlock:
			continue
		}
		return true
	}
	return false
}

// detourWorked reports whether out is chained through at least one non-direct detour and every
// resolved detour hop is currently ready and has a fresh working test result in this run.
func (m *OutboundMonitoring) detourWorked(out adapter.Outbound) bool {
	if !m.isChainedOutbound(out) {
		return false
	}
	reg := m.reg()
	if reg == nil {
		return false
	}
	checked := 0
	for _, dependency := range out.Dependencies() {
		if dependency == "" || dependency == out.Tag() {
			continue
		}
		depState, ok := reg.outbounds[dependency]
		if !ok || depState == nil || depState.outbound == nil {
			continue
		}
		leafTag := ResolveDetour(depState.outbound, N.NetworkTCP)
		leafState, ok := reg.outbounds[leafTag]
		if !ok || leafState == nil || leafState.outbound == nil {
			return false
		}
		switch leafState.outbound.Type() {
		case C.TypeDirect, C.TypeBlock:
			continue
		}
		if _, isGroup := reg.groups[leafTag]; isGroup {
			return false
		}
		if !adapter.IsReady(leafState.outbound) {
			return false
		}
		leafState.mu.Lock()
		okWorked := leafState.workedLocked()
		leafState.mu.Unlock()
		if !okWorked {
			return false
		}
		checked++
	}
	return checked > 0
}

func (m *OutboundMonitoring) shouldRetryColdChain(out adapter.Outbound) bool {
	return m.isChainedOutbound(out) && adapter.IsReady(out) && m.detourWorked(out)
}

// singleURLTest runs one non-staged URL test; when an untested chained outbound fails despite its
// tunnel reporting ready and its detour working, it retries once after chainColdRetryWait so a
// cold post-handshake stall on weak links does not leave the hop stuck at TimeoutDelay.
func (m *OutboundMonitoring) singleURLTest(
	parent context.Context,
	link string,
	out adapter.Outbound,
	factor time.Duration,
	worked bool,
) (uint16, error) {
	ctx, cancel := context.WithTimeout(parent, factor*m.urlTestTimeout)
	delay, err := urltest.URLTest(ctx, link, out)
	cancel()
	if (err == nil && delay > 0 && delay < TimeoutDelay) || worked || parent.Err() != nil {
		return delay, err
	}
	if !m.shouldRetryColdChain(out) {
		return delay, err
	}
	m.logger.Info("MONITORING ", out.Tag(), ": initial chain test failed (", err, "), retrying once")
	select {
	case <-parent.Done():
		return delay, parent.Err()
	case <-time.After(chainColdRetryWait):
	}
	if !m.shouldRetryColdChain(out) {
		return delay, err
	}
	retryCtx, retryCancel := context.WithTimeout(parent, factor*m.urlTestTimeout)
	defer retryCancel()
	return urltest.URLTest(retryCtx, link, out)
}

func (m *OutboundMonitoring) activeCycleID() uint64 {
	if id := m.cycleSeq.Load(); id > 0 {
		return id
	}
	return 1
}

// retestInvalidOnTraffic queues a background retest when real connections traverse an outbound
// that previously recorded a failed URL test, once invalidRetestCooldown has elapsed.
func (m *OutboundMonitoring) retestInvalidOnTraffic(matchOutbound adapter.Outbound) {
	if matchOutbound == nil {
		return
	}
	reg := m.reg()
	if reg == nil {
		return
	}
	tag := ResolveDetour(matchOutbound, N.NetworkTCP)
	state, ok := reg.outbounds[tag]
	if !ok || state == nil {
		return
	}
	if _, isGroup := reg.groups[tag]; isGroup {
		return
	}
	state.mu.Lock()
	due := state.invalid &&
		!state.from_cache &&
		state.history.Delay >= TimeoutDelay &&
		!state.testing &&
		!state.queued &&
		!state.priorityQueued &&
		time.Since(state.history.Time) >= invalidRetestCooldown
	state.mu.Unlock()
	if !due {
		return
	}
	m.access.Lock()
	running := m.started && !m.closed
	m.access.Unlock()
	if !running || m.parked(tag, state) || !adapter.IsReady(state.outbound) || !m.dependenciesReady(state) {
		return
	}
	m.enqueueTask(&testTask{
		outboundTag: tag,
		cycleID:     m.activeCycleID(),
		reason:      "traffic on failed outbound",
	})
}

// scheduleChainRecovery schedules one delayed recovery retest when an untested chained outbound
// settles as failed while its tunnel is ready and its detour works, so an idle screen also heals
// after a transient weak-network burst without looping indefinitely if the hop stays blocked.
func (m *OutboundMonitoring) scheduleChainRecovery(tag string, state *outboundState) {
	if state == nil || m.parked(tag, state) || !m.shouldRetryColdChain(state.outbound) {
		return
	}
	state.mu.Lock()
	if state.chainRecheckUsed || state.chainRecheckPending {
		state.mu.Unlock()
		return
	}
	state.chainRecheckUsed = true
	state.chainRecheckPending = true
	state.mu.Unlock()

	m.access.Lock()
	if !m.started || m.closed {
		m.access.Unlock()
		state.mu.Lock()
		state.chainRecheckPending = false
		state.mu.Unlock()
		return
	}
	m.schedulerWG.Add(1)
	m.access.Unlock()

	cooldown := invalidRetestCooldown
	go func() {
		defer m.schedulerWG.Done()
		timer := time.NewTimer(cooldown)
		defer timer.Stop()
		select {
		case <-m.ctx.Done():
			return
		case <-timer.C:
		}
		state.mu.Lock()
		state.chainRecheckPending = false
		due := state.invalid &&
			!state.from_cache &&
			state.history.Delay >= TimeoutDelay &&
			!state.testing &&
			!state.queued &&
			!state.priorityQueued
		state.mu.Unlock()
		if !due {
			return
		}
		if m.parked(tag, state) || !m.shouldRetryColdChain(state.outbound) || !m.dependenciesReady(state) {
			return
		}
		m.enqueueTask(&testTask{
			outboundTag: tag,
			cycleID:     m.activeCycleID(),
			reason:      "recheck failed chain hop",
		})
	}()
}
