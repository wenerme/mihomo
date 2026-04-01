package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outboundgroup/peakewma"
	"github.com/metacubex/mihomo/common/callback"
	"github.com/metacubex/mihomo/common/lru"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"golang.org/x/net/publicsuffix"
)

type LoadBalanceOption struct {
	Strategy string `group:"strategy,omitempty"`
	HashKey  string `group:"hash-key,omitempty"`
}

type LoadBalance struct {
	*GroupBase
	disableUDP     bool
	strategyFn     strategyFn
	testUrl        string
	expectedStatus string
}

type strategyFn = func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy

var errStrategy = errors.New("unsupported strategy")
var errHashKey = errors.New("unsupported hash-key")

// keyFn derives the value a hashing strategy pins a request on.
type keyFn = func(metadata *C.Metadata) string

// adaptivePool is the shared Peak-EWMA metric registry for the adaptive
// strategy. Metrics are keyed by proxy name and shared across all load-balance
// groups, so a proxy keeps one metric everywhere it appears.
var adaptivePool = peakewma.NewPool(peakewma.DefaultOptions())

// RecordProxySuccess / RecordProxyFailure are thin shims kept for external
// callers (e.g. other packages). The REST API uses the snapshot accessors below.
func RecordProxySuccess(proxyName string, latency time.Duration) {
	adaptivePool.RecordSuccess(proxyName, latency)
}

func RecordProxyFailure(proxyName string) { adaptivePool.RecordFailure(proxyName) }

// AdaptiveSnapshot is a monitoring view of one proxy's adaptive metrics.
type AdaptiveSnapshot = peakewma.Snapshot

// AdaptiveOptionsView is the active adaptive option set plus the derived alpha.
type AdaptiveOptionsView struct {
	peakewma.Options
	LatencyAlpha float64
}

// GetProxyAdaptiveSnapshot returns the full adaptive snapshot for a proxy.
func GetProxyAdaptiveSnapshot(proxyName string) (AdaptiveSnapshot, bool) {
	return adaptivePool.Snapshot(proxyName)
}

// GetAdaptiveOptions returns the active adaptive options (for debugging).
func GetAdaptiveOptions() AdaptiveOptionsView {
	o := adaptivePool.Options()
	return AdaptiveOptionsView{Options: o, LatencyAlpha: o.LatencyAlpha()}
}

func getKey(metadata *C.Metadata) string {
	if metadata == nil {
		return ""
	}

	if metadata.Host != "" {
		// ip host
		if ip := net.ParseIP(metadata.Host); ip != nil {
			return metadata.Host
		}

		if etld, err := publicsuffix.EffectiveTLDPlusOne(metadata.Host); err == nil {
			return etld
		}
	}

	if !metadata.DstIP.IsValid() {
		return ""
	}

	return metadata.DstIP.String()
}

func getKeyWithSrcAndDst(metadata *C.Metadata) string {
	dst := getKey(metadata)
	src := ""
	if metadata != nil {
		src = metadata.SrcIP.String()
	}

	return fmt.Sprintf("%s%s", src, dst)
}

// getKeyWithInUser pins on the authenticated inbound user instead of on an
// address. Both address-derived keys assume one client's traffic to one
// destination is one unit of work, which is false for a client whose single
// unit of work walks several destinations: the hash moves with the host, and
// the egress IP changes underneath a session the destination is tracking.
// The inbound user is the only identity the client itself controls, and
// `IN-USER` rules already match on it -- hence the option value `in-user`,
// which names the same thing those rules do. An unauthenticated request keeps
// the strategy's own key rather than collapsing every such request onto one
// node.
func getKeyWithInUser(fallback keyFn) keyFn {
	return func(metadata *C.Metadata) string {
		if metadata != nil && metadata.InUser != "" {
			return metadata.InUser
		}

		return fallback(metadata)
	}
}

// hashKey resolves the `hash-key` option into a decorator over whichever key
// the chosen strategy derives by default.
func hashKey(name string) (func(keyFn) keyFn, error) {
	switch name {
	case "":
		return func(fn keyFn) keyFn { return fn }, nil
	case "in-user":
		return getKeyWithInUser, nil
	}

	return nil, fmt.Errorf("%w: %s", errHashKey, name)
}

func jumpHash(key uint64, buckets int32) int32 {
	var b, j int64

	for j < int64(buckets) {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(int64(1)<<31) / float64((key>>33)+1)))
	}

	return int32(b)
}

// DialContext implements C.ProxyAdapter
func (lb *LoadBalance) DialContext(ctx context.Context, metadata *C.Metadata) (c C.Conn, err error) {
	proxy := lb.Unwrap(metadata, true)
	proxyName := proxy.Name()
	start := time.Now()

	// Track in-flight requests so the adaptive strategy can balance by load.
	adaptivePool.AddInflight(proxyName, 1)

	c, err = proxy.DialContext(ctx, metadata)

	if err != nil {
		lb.onDialFailed(proxy.Type(), err, lb.healthCheck)
		RecordProxyFailure(proxyName)
		adaptivePool.AddInflight(proxyName, -1)
		return
	}

	c.AppendToChains(lb)
	// Record successful dial latency for adaptive strategy
	RecordProxySuccess(proxyName, time.Since(start))

	if N.NeedHandshake(c) {
		handshakeStart := time.Now()
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			if err == nil {
				lb.onDialSuccess()
				// Record successful handshake latency
				RecordProxySuccess(proxyName, time.Since(handshakeStart))
			} else {
				lb.onDialFailed(proxy.Type(), err, lb.healthCheck)
				// Record handshake failure
				RecordProxyFailure(proxyName)
			}
		})
	}

	// Decrement in-flight once the connection is closed.
	c = callback.NewCloseCallbackConn(c, func() { adaptivePool.AddInflight(proxyName, -1) })

	return
}

// ListenPacketContext implements C.ProxyAdapter
func (lb *LoadBalance) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (pc C.PacketConn, err error) {
	proxy := lb.Unwrap(metadata, true)
	proxyName := proxy.Name()
	adaptivePool.AddInflight(proxyName, 1)

	pc, err = proxy.ListenPacketContext(ctx, metadata)
	if err != nil {
		adaptivePool.AddInflight(proxyName, -1)
		return nil, err
	}
	pc.AppendToChains(lb)
	pc = callback.NewCloseCallbackPacketConn(pc, func() { adaptivePool.AddInflight(proxyName, -1) })
	return pc, nil
}

// SupportUDP implements C.ProxyAdapter
func (lb *LoadBalance) SupportUDP() bool {
	return !lb.disableUDP
}

// IsL3Protocol implements C.ProxyAdapter
func (lb *LoadBalance) IsL3Protocol(metadata *C.Metadata) bool {
	return lb.Unwrap(metadata, false).IsL3Protocol(metadata)
}

func strategyRoundRobin(url string) strategyFn {
	idx := 0
	idxMutex := sync.Mutex{}
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		idxMutex.Lock()
		defer idxMutex.Unlock()

		i := 0
		length := len(proxies)

		if touch {
			defer func() {
				idx = (idx + i) % length
			}()
		}

		for ; i < length; i++ {
			id := (idx + i) % length
			proxy := proxies[id]
			if proxy.AliveForTestUrl(url) {
				i++
				return proxy
			}
		}

		return proxies[0]
	}
}

func strategyConsistentHashing(url string, keyOf keyFn) strategyFn {
	maxRetry := 5
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		key := utils.MapHash(keyOf(metadata))
		buckets := int32(len(proxies))
		for i := 0; i < maxRetry; i, key = i+1, key+1 {
			idx := jumpHash(key, buckets)
			proxy := proxies[idx]
			if proxy.AliveForTestUrl(url) {
				return proxy
			}
		}

		// when availability is poor, traverse the entire list to get the available nodes
		for _, proxy := range proxies {
			if proxy.AliveForTestUrl(url) {
				return proxy
			}
		}

		return proxies[0]
	}
}

func strategyStickySessions(url string, keyOf keyFn) strategyFn {
	ttl := time.Minute * 10
	maxRetry := 5
	lruCache := lru.New[uint64, int](
		lru.WithAge[uint64, int](int64(ttl.Seconds())),
		lru.WithSize[uint64, int](1000))
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		key := utils.MapHash(keyOf(metadata))
		length := len(proxies)
		idx, has := lruCache.Get(key)
		if !has || idx >= length {
			idx = int(jumpHash(key+uint64(time.Now().UnixNano()), int32(length)))
		}

		nowIdx := idx
		for i := 1; i < maxRetry; i++ {
			proxy := proxies[nowIdx]
			if proxy.AliveForTestUrl(url) {
				if !has || nowIdx != idx {
					lruCache.Set(key, nowIdx)
				}

				return proxy
			} else {
				nowIdx = int(jumpHash(key+uint64(time.Now().UnixNano()), int32(length)))
			}
		}

		lruCache.Set(key, 0)
		return proxies[0]
	}
}

// parseAdaptiveOptions maps load-balance group config into peakewma.Options and
// applies it to the shared pool. This is the only place the host config couples
// to the algorithm; everything numeric lives in the peakewma package.
func parseAdaptiveOptions(config map[string]any) {
	opts := peakewma.DefaultOptions()
	if n, ok := configInt(config["sample-window"]); ok && n > 1 {
		opts.SampleWindow = n
	}
	if w, ok := config["failure-weight"].(float64); ok && w >= 0 {
		opts.FailureWeight = w
	}
	if w, ok := config["jitter-weight"].(float64); ok && w >= 0 {
		opts.JitterWeight = w
	}
	if alpha, ok := config["alpha"].(float64); ok && alpha > 0 && alpha <= 1 {
		opts.Alpha = alpha // explicit override of the window-derived alpha
	}
	adaptivePool.SetOptions(opts)
}

func configInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}

// strategyAdaptive uses the shared Peak-EWMA pool with P2C selection. The host
// layer only: filters alive proxies, maps names back to proxies, and seeds cold
// starts from the URL-test delay. All scoring/selection lives in peakewma.Pool.
func strategyAdaptive(url string) strategyFn {
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		var names []string
		byName := make(map[string]C.Proxy, len(proxies))
		for _, p := range proxies {
			if p.AliveForTestUrl(url) {
				names = append(names, p.Name())
				byName[p.Name()] = p
			}
		}
		if len(names) == 0 {
			return proxies[0] // all down: fall back to first
		}

		seed := func(name string) float64 {
			if p, ok := byName[name]; ok {
				return float64(p.LastDelayForTestUrl(url))
			}
			return 0
		}
		return byName[adaptivePool.Pick(names, seed)]
	}
}

// Unwrap implements C.ProxyAdapter
func (lb *LoadBalance) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	proxies := lb.GetProxies(touch)
	return lb.strategyFn(proxies, metadata, touch)
}

// MarshalJSON implements C.ProxyAdapter
func (lb *LoadBalance) MarshalJSON() ([]byte, error) {
	var all []string
	for _, proxy := range lb.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":           lb.Type().String(),
		"all":            all,
		"testUrl":        lb.testUrl,
		"expectedStatus": lb.expectedStatus,
		"hidden":         lb.Hidden(),
		"icon":           lb.Icon(),
		"emptyFallback":  lb.EmptyFallback().Name(),
	})
}

func (lb *LoadBalance) Providers() []P.ProxyProvider {
	return lb.providers
}

func (lb *LoadBalance) Proxies() []C.Proxy {
	return lb.GetProxies(false)
}

func (lb *LoadBalance) Now() string {
	return ""
}

func NewLoadBalance(option GroupCommonOption, loadBalanceOption LoadBalanceOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (lb *LoadBalance, err error) {
	var strategyFn strategyFn
	withKey, err := hashKey(loadBalanceOption.HashKey)
	if err != nil {
		return nil, err
	}
	switch loadBalanceOption.Strategy {
	case "", "consistent-hashing":
		strategyFn = strategyConsistentHashing(option.URL, withKey(getKey))
	case "round-robin":
		// Rejected rather than ignored: round-robin hashes nothing, so a
		// hash-key here means the config expects stickiness it will not get.
		if loadBalanceOption.HashKey != "" {
			return nil, fmt.Errorf("%w: round-robin does not hash", errHashKey)
		}
		strategyFn = strategyRoundRobin(option.URL)
	case "sticky-sessions":
		strategyFn = strategyStickySessions(option.URL, withKey(getKeyWithSrcAndDst))
	case "adaptive":
		if loadBalanceOption.HashKey != "" {
			return nil, fmt.Errorf("%w: adaptive does not hash", errHashKey)
		}
		strategyFn = strategyAdaptive(option.URL)
	default:
		return nil, fmt.Errorf("%w: %s", errStrategy, loadBalanceOption.Strategy)
	}
	return &LoadBalance{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.LoadBalance,
			Hidden:         option.Hidden,
			Icon:           option.Icon,
			Filter:         option.Filter,
			ExcludeFilter:  option.ExcludeFilter,
			ExcludeType:    option.ExcludeType,
			TestTimeout:    option.TestTimeout,
			MaxFailedTimes: option.MaxFailedTimes,
			EmptyFallback:  emptyFallback,
			Providers:      providers,
		}),
		strategyFn:     strategyFn,
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
	}, nil
}
