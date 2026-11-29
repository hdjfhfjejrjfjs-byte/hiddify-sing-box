package monitoring

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func overrideChainTimers(t *testing.T, retryWait, retestCooldown time.Duration) {
	t.Helper()
	origRetry := chainColdRetryWait
	origCooldown := invalidRetestCooldown
	chainColdRetryWait = retryWait
	invalidRetestCooldown = retestCooldown
	t.Cleanup(func() {
		chainColdRetryWait = origRetry
		invalidRetestCooldown = origCooldown
	})
}

func TestH_TimeoutFactorScalesChainedOutbounds(t *testing.T) {
	direct := &hTypedOutbound{fakeOutbound: fakeOutbound{tag: "direct"}, outboundType: C.TypeDirect}
	trojan := &hTypedOutbound{fakeOutbound: fakeOutbound{tag: "trojan"}, outboundType: C.TypeTrojan}
	soar := &hTypedOutbound{fakeOutbound: fakeOutbound{tag: "soar"}, outboundType: C.TypeSoar}
	sel := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: []string{"trojan", "direct"}, selected: trojan}
	warpOverSelect := &fakeOutbound{tag: "warp-extra", deps: []string{"select"}}
	overDirect := &fakeOutbound{tag: "over-direct", deps: []string{"direct"}}
	warpOverSoar := &fakeOutbound{tag: "warp-over-soar", deps: []string{"soar"}}

	m := newTestMonitor(t, nil, option.MonitoringOptions{}, direct, trojan, soar, sel, warpOverSelect, overDirect, warpOverSoar)
	registry, err := m.buildRegistry(newMonitoringRegistry())
	require.NoError(t, err)
	m.registry.Store(registry)

	require.Equal(t, time.Duration(1), m.timeoutFactor(trojan), "single-hop proxy keeps base timeout")
	require.Equal(t, time.Duration(1), m.timeoutFactor(sel), "group selecting a single-hop proxy keeps base timeout")
	require.Equal(t, time.Duration(1), m.timeoutFactor(overDirect), "detour to direct is not a proxy chain")
	require.Equal(t, time.Duration(chainedTimeoutFactor), m.timeoutFactor(warpOverSelect), "chained hop over selector gets 2x timeout")
	require.Equal(t, time.Duration(dnsTunnelTimeoutFactor), m.timeoutFactor(warpOverSoar), "DNS tunnel factor still dominates")

	sel.selected = direct
	require.Equal(t, time.Duration(1), m.timeoutFactor(warpOverSelect), "group currently resolving to direct is not treated as chained")
}

// Reproduces the millisecond-0 reload probe on Extra Security WARP over Trojan: when the detour
// works and the chain hop reports ready, a transient failure on the first non-staged URLTest is
// retried once instead of leaving the hop stuck at TimeoutDelay. When the detour itself failed, no
// retry is wasted.
func TestH_ColdChainTestRetriesOnceWhenDetourWorks(t *testing.T) {
	overrideChainTimers(t, 25*time.Millisecond, 5*time.Second)
	url, addr := noContentServer(t)

	var warpCalls atomic.Int32
	trojan := &fakeOutbound{tag: "trojan", dial: dialTo(addr, func(context.Context) error {
		time.Sleep(5 * time.Millisecond)
		return nil
	})}
	sel := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: []string{"trojan"}, selected: trojan}
	warp := &fakeOutbound{
		tag:  "warp-extra",
		deps: []string{"select"},
		dial: dialTo(addr, func(context.Context) error {
			if warpCalls.Add(1) == 1 {
				return context.DeadlineExceeded
			}
			time.Sleep(5 * time.Millisecond)
			return nil
		}),
	}

	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(200 * time.Millisecond),
	}, trojan, sel, warp)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))

	// Detour working -> cold chain hop retries once and succeeds.
	setHistory(m, "trojan", 120, false, nil)
	his, err := m.tester(context.Background(), "warp-extra", nil, false, false)
	require.NoError(t, err)
	require.Greater(t, his.Delay, uint16(0))
	require.Less(t, his.Delay, TimeoutDelay)
	require.GreaterOrEqual(t, warpCalls.Load(), int32(2))

	// Detour failed -> cold chain hop does NOT waste a retry.
	var deadCalls atomic.Int32
	warpOnDead := &fakeOutbound{
		tag:  "warp-dead-detour",
		deps: []string{"select"},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			deadCalls.Add(1)
			return nil, errors.New("detour broken")
		},
	}
	m2 := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(200 * time.Millisecond),
	}, trojan, sel, warpOnDead)
	require.NoError(t, htest.Start(m2, adapter.StartStateInitialize))
	setHistory(m2, "trojan", TimeoutDelay, false, nil)
	his2, err2 := m2.tester(context.Background(), "warp-dead-detour", nil, false, false)
	require.Error(t, err2)
	require.Equal(t, TimeoutDelay, his2.Delay)
	require.Equal(t, int32(1), deadCalls.Load(), "must not retry when detour itself failed")
}

// Reproduces real browser traffic flowing through WARP while Hiddify's UI shows WARP as failed:
// once invalidRetestCooldown has elapsed, RoutedConnection/RoutedFlow triggers a background retest
// and heals Delay without waiting for the 10-minute periodic cycle.
func TestH_RoutedTrafficHealsFailedOutboundAfterCooldown(t *testing.T) {
	overrideChainTimers(t, 20*time.Millisecond, 80*time.Millisecond)
	url, addr := noContentServer(t)

	var healthy atomic.Bool
	trojan := &fakeOutbound{tag: "trojan", dial: dialTo(addr, func(context.Context) error {
		time.Sleep(4 * time.Millisecond)
		return nil
	})}
	sel := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: []string{"trojan"}, selected: trojan}
	warp := &fakeOutbound{
		tag:  "warp-extra",
		deps: []string{"select"},
		dial: dialTo(addr, func(context.Context) error {
			if !healthy.Load() {
				return context.DeadlineExceeded
			}
			time.Sleep(5 * time.Millisecond)
			return nil
		}),
	}

	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(150 * time.Millisecond),
	}, trojan, sel, warp)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.access.Lock()
	m.started = true
	m.access.Unlock()
	m.workerWG.Add(1)
	go m.workerLoop()

	setHistory(m, "trojan", 100, false, nil)
	// Record an already-expired failed test on warp-extra (preventing idle recovery from being the trigger).
	state := m.reg().outbounds["warp-extra"]
	state.mu.Lock()
	state.invalid = true
	state.from_cache = false
	state.history = adapter.URLTestHistory{
		Time:  time.Now().Add(-time.Second),
		Delay: TimeoutDelay,
		Error: "context deadline exceeded",
	}
	state.mu.Unlock()

	healthy.Store(true)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	_ = m.RoutedConnection(context.Background(), c1, adapter.InboundContext{}, nil, warp)

	require.Eventually(t, func() bool {
		d := m.getUrlTest("warp-extra").Delay
		return d > 0 && d < TimeoutDelay
	}, 2*time.Second, 10*time.Millisecond, "traffic through a failed ready outbound must trigger recovery retest")
}

// Even with zero browser traffic, an untested chained outbound whose initial test fails during a
// weak-network burst schedules a single automatic post-settle recovery check once cooldown passes,
// and stops after one failed recovery check if the hop remains genuinely blocked.
func TestH_IdleChainRecoveryHealsOnceWithoutInfiniteLoop(t *testing.T) {
	overrideChainTimers(t, 20*time.Millisecond, 90*time.Millisecond)
	url, addr := noContentServer(t)

	var attempts atomic.Int32
	trojan := &fakeOutbound{tag: "trojan", dial: dialTo(addr, func(context.Context) error {
		time.Sleep(4 * time.Millisecond)
		return nil
	})}
	sel := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: []string{"trojan"}, selected: trojan}
	// Fails both attempts of the initial task (1 + 1 cold retry = 2), then succeeds on the
	// scheduled idle recovery check (attempt 3).
	warp := &fakeOutbound{
		tag:  "warp-idle-heal",
		deps: []string{"select"},
		dial: dialTo(addr, func(context.Context) error {
			if attempts.Add(1) <= 2 {
				return context.DeadlineExceeded
			}
			time.Sleep(5 * time.Millisecond)
			return nil
		}),
	}

	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(150 * time.Millisecond),
	}, trojan, sel, warp)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.access.Lock()
	m.started = true
	m.access.Unlock()
	m.workerWG.Add(1)
	go m.workerLoop()

	setHistory(m, "trojan", 90, false, nil)
	require.True(t, m.enqueueTask(&testTask{
		outboundTag: "warp-idle-heal",
		cycleID:     1,
		reason:      "replaced by a reload",
	}))

	require.Eventually(t, func() bool {
		d := m.getUrlTest("warp-idle-heal").Delay
		return d > 0 && d < TimeoutDelay
	}, 2*time.Second, 10*time.Millisecond, "idle chain recovery must heal transient startup timeout")

	// Genuinely dead chain hop: initial task (2 attempts) + 1 scheduled recovery (2 attempts) = 4
	// attempts total, then stops without looping forever.
	var deadAttempts atomic.Int32
	deadWarp := &fakeOutbound{
		tag:  "warp-always-dead",
		deps: []string{"select"},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			deadAttempts.Add(1)
			return nil, errors.New("blocked")
		},
	}
	mDead := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(150 * time.Millisecond),
	}, trojan, sel, deadWarp)
	require.NoError(t, htest.Start(mDead, adapter.StartStateInitialize))
	mDead.access.Lock()
	mDead.started = true
	mDead.access.Unlock()
	mDead.workerWG.Add(1)
	go mDead.workerLoop()

	setHistory(mDead, "trojan", 90, false, nil)
	require.True(t, mDead.enqueueTask(&testTask{
		outboundTag: "warp-always-dead",
		cycleID:     1,
		reason:      "replaced by a reload",
	}))
	require.Eventually(t, func() bool {
		return deadAttempts.Load() == 4
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(220 * time.Millisecond)
	require.Equal(t, int32(4), deadAttempts.Load(), "idle recovery check must not loop endlessly when hop stays dead")
}
