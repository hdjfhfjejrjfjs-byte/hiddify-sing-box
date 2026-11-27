package monitoring_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/group/balancer"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/stretchr/testify/require"
)

type memberCheckTestOutbound struct {
	tag   string
	delay time.Duration
	addr  M.Socksaddr
}

func (o *memberCheckTestOutbound) Type() string           { return "proxy" }
func (o *memberCheckTestOutbound) Tag() string            { return o.tag }
func (o *memberCheckTestOutbound) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (o *memberCheckTestOutbound) Dependencies() []string { return nil }
func (o *memberCheckTestOutbound) Status() adapter.Status { return adapter.StatusReady }

func (o *memberCheckTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination != o.addr {
		return nil, errors.New("unexpected destination: " + destination.String())
	}
	select {
	case <-time.After(o.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}

func (o *memberCheckTestOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

type memberCheckOutboundManager struct {
	adapter.OutboundManager
	list []adapter.Outbound
}

func (m *memberCheckOutboundManager) Outbounds() []adapter.Outbound { return m.list }
func (m *memberCheckOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	for _, out := range m.list {
		if out.Tag() == tag {
			return out, true
		}
	}
	return nil, false
}

type memberCheckEndpointManager struct {
	adapter.EndpointManager
}

func (memberCheckEndpointManager) Endpoints() []adapter.Endpoint { return nil }

// When Extra Security (WARP) detours through "select" -> "auto" (LowestDelay) -> [cfWorkerProxy,
// realVPSProxy], a Cloudflare Worker node answers HTTP generate_204 in 5ms while returning 502 Bad
// Gateway to WARP edge IPs. RegisterGroupMemberCheck on "select" rejects cfWorkerProxy before any
// interim or final green delay is published, so LowestDelay selects realVPSProxy instead of getting
// trapped on cfWorkerProxy.
func TestH_MemberCheckEliminatesNestedGroupFalsePositives(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	targetAddr := M.ParseSocksaddr(server.Listener.Addr().String())

	cfWorkerProxy := &memberCheckTestOutbound{
		tag:   "cf-worker",
		delay: 5 * time.Millisecond,
		addr:  targetAddr,
	}
	realVPSProxy := &memberCheckTestOutbound{
		tag:   "real-vps",
		delay: 80 * time.Millisecond,
		addr:  targetAddr,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = service.ContextWithDefaultRegistry(ctx)
	ctx = pause.WithDefaultManager(ctx)
	historyStorage := urltest.NewHistoryStorage()
	ctx = service.ContextWithPtr(ctx, historyStorage)

	outMgr := &memberCheckOutboundManager{}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, memberCheckEndpointManager{})

	nopLogger := log.NewNOPFactory().NewLogger("member-check-test")
	monitor, err := monitoring.NewOutboundMonitoring(ctx, nopLogger, option.MonitoringOptions{
		Interval:         badoption.Duration(time.Hour),
		Workers:          2,
		DebounceWindow:   badoption.Duration(10 * time.Millisecond),
		URLTestTimeout:   badoption.Duration(2 * time.Second),
		OnDemandTimeouts: badoption.Listable[badoption.Duration]{badoption.Duration(500 * time.Millisecond), badoption.Duration(2 * time.Second)},
		URLs:             []string{server.URL + "/generate_204"},
	})
	require.NoError(t, err)
	defer monitor.Close()
	service.MustRegisterPtr[monitoring.OutboundMonitoring](ctx, monitor)

	autoOutbound, err := balancer.NewLoadBalance(ctx, nil, nopLogger, "auto", option.BalancerOutboundOptions{
		Outbounds: []string{cfWorkerProxy.Tag(), realVPSProxy.Tag()},
		Strategy:  balancer.StrategyLowestDelay,
	})
	require.NoError(t, err)

	selectOutbound, err := group.NewSelector(ctx, nil, nopLogger, "select", option.SelectorOutboundOptions{
		Outbounds: []string{"auto", cfWorkerProxy.Tag(), realVPSProxy.Tag()},
		Default:   "auto",
	})
	require.NoError(t, err)

	outMgr.list = []adapter.Outbound{cfWorkerProxy, realVPSProxy, autoOutbound, selectOutbound}

	// Start Initialize + Start stages as Box.preStart does.
	require.NoError(t, htest.Start(monitor, adapter.StartStateInitialize))
	var rejectCFWorker atomic.Bool
	rejectCFWorker.Store(true)
	unregister := monitor.RegisterGroupMemberCheck("select", func(ctx context.Context, outbound adapter.Outbound) error {
		if outbound.Tag() == cfWorkerProxy.Tag() && rejectCFWorker.Load() {
			return errors.New("dial tcp 162.159.198.2:443: unexpected status: 502 Bad Gateway")
		}
		return nil
	})
	defer unregister()

	auto := autoOutbound.(*balancer.Balancer)
	defer auto.Close()
	require.NoError(t, auto.Start())
	require.NoError(t, htest.Start(selectOutbound.(adapter.Lifecycle), adapter.StartStateStart))

	// Watch every event on "" and "auto" to guarantee cf-worker NEVER publishes a green (< TimeoutDelay)
	// interim or final delay while rejectCFWorker is true.
	allEvents, err := monitor.SubscribeGroup("")
	require.NoError(t, err)
	defer monitor.UnsubscribeGroup("", allEvents)

	var falsePositiveSeen atomic.Bool
	var watcherWG sync.WaitGroup
	watcherWG.Add(1)
	stopWatch := make(chan struct{})
	go func() {
		defer watcherWG.Done()
		for {
			select {
			case <-stopWatch:
				return
			case _, ok := <-allEvents:
				if !ok {
					return
				}
				if !rejectCFWorker.Load() {
					continue
				}
				if h := monitor.OutboundsHistory("")[cfWorkerProxy.Tag()]; h != nil && h.Delay > 0 && h.Delay < monitoring.TimeoutDelay {
					falsePositiveSeen.Store(true)
				}
				if h := monitor.OutboundsHistory("auto")[cfWorkerProxy.Tag()]; h != nil && h.Delay > 0 && h.Delay < monitoring.TimeoutDelay {
					falsePositiveSeen.Store(true)
				}
			}
		}
	}()
	defer func() {
		close(stopWatch)
		watcherWG.Wait()
	}()

	require.NoError(t, auto.PostStart())
	require.NoError(t, htest.Start(monitor, adapter.StartStatePostStart))

	// Wait for initial tests to complete and LowestDelay ("auto") to select real-vps.
	autoGroup := autoOutbound.(adapter.OutboundGroup)
	require.Eventually(t, func() bool {
		h := monitor.OutboundsHistory("auto")
		cfHis, vpHis := h[cfWorkerProxy.Tag()], h[realVPSProxy.Tag()]
		return cfHis != nil && cfHis.Delay == monitoring.TimeoutDelay &&
			vpHis != nil && vpHis.Delay > 0 && vpHis.Delay < monitoring.TimeoutDelay &&
			autoGroup.Selected(N.NetworkTCP).Tag() == realVPSProxy.Tag()
	}, 5*time.Second, 15*time.Millisecond)

	cfHis := monitor.OutboundsHistory("")[cfWorkerProxy.Tag()]
	require.NotNil(t, cfHis)
	require.Equal(t, monitoring.TimeoutDelay, cfHis.Delay)
	require.Contains(t, cfHis.Error, "502 Bad Gateway")
	require.False(t, falsePositiveSeen.Load(), "cf-worker must never emit an interim or final green delay")

	// Staged on-demand TestNow must also fail with 502 Bad Gateway and zero false positives.
	require.NoError(t, monitor.TestNow(cfWorkerProxy.Tag()))
	time.Sleep(150 * time.Millisecond)
	cfHis = monitor.OutboundsHistory("")[cfWorkerProxy.Tag()]
	require.Equal(t, monitoring.TimeoutDelay, cfHis.Delay)
	require.Contains(t, cfHis.Error, "502 Bad Gateway")
	require.False(t, falsePositiveSeen.Load(), "staged TestNow must never emit a green delay")
	require.Equal(t, realVPSProxy.Tag(), autoGroup.Selected(N.NetworkTCP).Tag())

	// InvalidateTest (called by Balancer on dial failure) also keeps cf-worker at TimeoutDelay.
	require.NoError(t, monitor.InvalidateTest(cfWorkerProxy.Tag()))
	time.Sleep(150 * time.Millisecond)
	cfHis = monitor.OutboundsHistory("")[cfWorkerProxy.Tag()]
	require.Equal(t, monitoring.TimeoutDelay, cfHis.Delay)
	require.Contains(t, cfHis.Error, "502 Bad Gateway")
	require.False(t, falsePositiveSeen.Load())
	require.Equal(t, realVPSProxy.Tag(), autoGroup.Selected(N.NetworkTCP).Tag())

	// Unregistering the member check (e.g. when WARPEndpoint closes) lets cf-worker pass URLTest again.
	rejectCFWorker.Store(false)
	unregister()
	require.NoError(t, monitor.InvalidateTest(cfWorkerProxy.Tag()))
	require.Eventually(t, func() bool {
		h := monitor.OutboundsHistory("")[cfWorkerProxy.Tag()]
		return h != nil && h.Delay > 0 && h.Delay < monitoring.TimeoutDelay && h.Error == ""
	}, 3*time.Second, 15*time.Millisecond)
}

// Registering a member check directly against a single non-group outbound tag checks only that
// outbound and leaves unrelated outbounds untouched.
func TestH_MemberCheckDirectNonGroupOutboundTag(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	targetAddr := M.ParseSocksaddr(server.Listener.Addr().String())

	blockedProxy := &memberCheckTestOutbound{tag: "single-detour", delay: 5 * time.Millisecond, addr: targetAddr}
	otherProxy := &memberCheckTestOutbound{tag: "unrelated-proxy", delay: 5 * time.Millisecond, addr: targetAddr}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = service.ContextWithDefaultRegistry(ctx)
	ctx = pause.WithDefaultManager(ctx)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &memberCheckOutboundManager{list: []adapter.Outbound{blockedProxy, otherProxy}})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, memberCheckEndpointManager{})

	monitor, err := monitoring.NewOutboundMonitoring(ctx, log.NewNOPFactory().NewLogger("test"), option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLTestTimeout: badoption.Duration(2 * time.Second),
		URLs:           []string{server.URL + "/generate_204"},
	})
	require.NoError(t, err)
	defer monitor.Close()

	require.NoError(t, htest.Start(monitor, adapter.StartStateInitialize))
	unregister := monitor.RegisterGroupMemberCheck("single-detour", func(ctx context.Context, outbound adapter.Outbound) error {
		return errors.New("WARP blocked on single-detour")
	})
	defer unregister()
	require.NoError(t, htest.Start(monitor, adapter.StartStatePostStart))

	require.Eventually(t, func() bool {
		h := monitor.OutboundsHistory("")
		b, o := h["single-detour"], h["unrelated-proxy"]
		return b != nil && b.Delay == monitoring.TimeoutDelay &&
			o != nil && o.Delay > 0 && o.Delay < monitoring.TimeoutDelay
	}, 3*time.Second, 15*time.Millisecond)
	require.Contains(t, monitor.OutboundsHistory("")["single-detour"].Error, "WARP blocked on single-detour")
}
