// Package peakewma implements a self-contained Peak-EWMA + Power-of-Two-Choices
// (P2C) load-balancing core.
//
// It has no dependency on mihomo types. Callers feed connection outcomes
// (latency, failure, in-flight count) keyed by an opaque string, and ask the
// pool to Pick the best key among a candidate set. The only thing that couples
// to the host system is the metric collection at the call sites.
//
// Cost model (lower is better):
//
//	cost = effectiveLatency * (inflight + 1) * failurePenalty
//	effectiveLatency = ewmaLatency + JitterWeight*ewmaJitter
//	failurePenalty   = 1 + FailureWeight*failureRate   (failureRate decays over time)
//
// Latency/jitter use a long EWMA (alpha = 2/(SampleWindow+1)) so metrics are
// smooth; the failure rate uses a faster EWMA plus time decay so a flapping
// endpoint is penalised quickly yet recovers automatically.
package peakewma

import (
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Options tunes the cost model. Use DefaultOptions and override fields.
type Options struct {
	// SampleWindow is the effective EWMA window in samples for latency/jitter.
	// alpha = 2/(N+1); larger window => longer memory => smoother metrics.
	SampleWindow int
	// Alpha, when > 0, overrides the SampleWindow-derived latency alpha.
	Alpha float64
	// FailureWeight multiplies the failure penalty applied to cost.
	FailureWeight float64
	// JitterWeight controls how much jitter inflates the effective latency.
	JitterWeight float64
	// FailureAlpha is the (fast) EWMA factor for the failure rate.
	FailureAlpha float64
	// FailureDecayTau is the time constant (seconds) to decay a stale failure
	// rate back toward healthy. 0 disables decay.
	FailureDecayTau float64
	// SeedLatencyMs seeds a cold endpoint's latency when no external seed is
	// supplied, so it is explored but not blindly preferred.
	SeedLatencyMs float64
}

// DefaultOptions returns sane defaults (300-sample window, 3x failure weight).
func DefaultOptions() Options {
	return Options{
		SampleWindow:    300,
		FailureWeight:   3,
		JitterWeight:    1,
		FailureAlpha:    0.25,
		FailureDecayTau: 30,
		SeedLatencyMs:   200,
	}
}

// LatencyAlpha is the EWMA factor for latency/jitter, derived from SampleWindow
// (alpha = 2/(N+1)) unless Alpha is set explicitly.
func (o Options) LatencyAlpha() float64 {
	if o.Alpha > 0 {
		return o.Alpha
	}
	if o.SampleWindow < 1 {
		return 1
	}
	return 2.0 / float64(o.SampleWindow+1)
}

// Metric holds the Peak-EWMA state for a single endpoint. Safe for concurrent use.
type Metric struct {
	inflight atomic.Int64

	mu          sync.RWMutex
	ewmaLatency float64   // EWMA latency in ms
	ewmaJitter  float64   // EWMA jitter (|delta latency|) in ms
	failureRate float64   // EWMA failure rate in [0,1]
	lastLatency float64   // last latency sample, for jitter
	lastFailure time.Time // last time failureRate was touched, for decay
	samples     int       // number of recorded samples
}

// AddInflight adjusts the in-flight counter, clamped at zero.
func (m *Metric) AddInflight(delta int64) {
	if m.inflight.Add(delta) < 0 {
		m.inflight.Store(0)
	}
}

// Inflight returns the current in-flight count.
func (m *Metric) Inflight() int64 { return m.inflight.Load() }

// RecordSuccess feeds a successful observation with its latency.
func (m *Metric) RecordSuccess(latency time.Duration, opts Options) {
	latencyMs := float64(latency.Microseconds()) / 1000.0
	alpha := opts.LatencyAlpha()

	m.mu.Lock()
	defer m.mu.Unlock()

	// Success decays the failure rate toward 0.
	m.failureRate = (1 - opts.FailureAlpha) * m.failureRate
	m.lastFailure = time.Now()

	if m.samples == 0 {
		m.ewmaLatency = latencyMs
	} else {
		m.ewmaLatency = alpha*latencyMs + (1-alpha)*m.ewmaLatency
		jitter := math.Abs(latencyMs - m.lastLatency)
		m.ewmaJitter = alpha*jitter + (1-alpha)*m.ewmaJitter
	}
	m.lastLatency = latencyMs
	m.samples++
}

// RecordFailure feeds a failed observation.
func (m *Metric) RecordFailure(opts Options) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Failure pushes the rate toward 1 quickly (fast alpha). We do NOT inflate
	// latency here: latency stays a clean signal of real round-trip time, and
	// the (superlinear) failure penalty in the cost model handles deprioritising
	// a failing endpoint. This avoids double-counting and lets a recovered node
	// shed its penalty quickly via failure-rate decay instead of waiting for the
	// long latency window to wash out an inflated value.
	m.failureRate = opts.FailureAlpha*1.0 + (1-opts.FailureAlpha)*m.failureRate
	m.lastFailure = time.Now()
	m.samples++
}

// effectiveFailureRate applies time decay to a stored failure rate, so an
// endpoint that failed a while ago but has been idle recovers automatically.
func effectiveFailureRate(failRate float64, lastFail time.Time, opts Options) float64 {
	if failRate > 0 && opts.FailureDecayTau > 0 && !lastFail.IsZero() {
		elapsed := time.Since(lastFail).Seconds()
		failRate *= math.Exp(-elapsed / opts.FailureDecayTau)
	}
	return failRate
}

// failurePenalty grows superlinearly as the failure rate approaches 1, so a
// near-always-failing endpoint is pushed to a very high cost even if its last
// (rare) success had a low latency. penalty = 1 + FailureWeight*f/(1-f).
func failurePenalty(failRate float64, opts Options) float64 {
	denom := 1 - failRate
	if denom < 0.02 {
		denom = 0.02 // cap so the penalty stays finite
	}
	return 1.0 + opts.FailureWeight*failRate/denom
}

// effLatency returns the cold-start-seeded, jitter-inflated latency.
func effLatency(latency, jitter, seedLatencyMs float64, samples int, opts Options) float64 {
	if samples == 0 || latency <= 0 {
		if seedLatencyMs > 0 {
			latency = seedLatencyMs
		} else {
			latency = opts.SeedLatencyMs
		}
	}
	eff := latency + opts.JitterWeight*jitter
	if eff < 1 {
		eff = 1
	}
	return eff
}

// Cost returns the current cost (lower is better). seedLatencyMs seeds a cold
// endpoint from an external hint (e.g. a health-check delay); pass 0 for none.
func (m *Metric) Cost(seedLatencyMs float64, opts Options) float64 {
	m.mu.RLock()
	latency := m.ewmaLatency
	jitter := m.ewmaJitter
	failRate := effectiveFailureRate(m.failureRate, m.lastFailure, opts)
	samples := m.samples
	m.mu.RUnlock()

	return effLatency(latency, jitter, seedLatencyMs, samples, opts) *
		(float64(m.inflight.Load()) + 1.0) * failurePenalty(failRate, opts)
}

// Snapshot is a read-only view of a Metric for monitoring/debugging. Cost and
// EffFailureRate reflect exactly what the selector uses (decayed, seeded), so
// the debug endpoint shows the real basis for selection rather than raw state.
type Snapshot struct {
	Latency        float64
	FailureRate    float64 // raw stored EWMA failure rate
	EffFailureRate float64 // time-decayed rate actually used in cost
	Jitter         float64
	Inflight       int64
	Samples        int
	Cost           float64 // current cost (lower = preferred); no external seed
}

// Snapshot returns the current metrics, including the computed cost.
func (m *Metric) Snapshot(opts Options) Snapshot {
	m.mu.RLock()
	latency := m.ewmaLatency
	jitter := m.ewmaJitter
	rawFail := m.failureRate
	samples := m.samples
	lastFail := m.lastFailure
	m.mu.RUnlock()

	effFail := effectiveFailureRate(rawFail, lastFail, opts)
	inflight := m.inflight.Load()
	cost := effLatency(latency, jitter, 0, samples, opts) * (float64(inflight) + 1.0) * failurePenalty(effFail, opts)

	return Snapshot{
		Latency:        latency,
		FailureRate:    rawFail,
		EffFailureRate: effFail,
		Jitter:         jitter,
		Inflight:       inflight,
		Samples:        samples,
		Cost:           cost,
	}
}

// Pool is a keyed registry of Metrics plus P2C selection. The metric set is
// global/shared (keys are opaque, e.g. proxy names), so the same endpoint keeps
// one metric across all callers. Safe for concurrent use.
type Pool struct {
	metrics sync.Map // key string -> *Metric
	opts    atomic.Pointer[Options]
}

// NewPool creates a Pool with the given options.
func NewPool(opts Options) *Pool {
	p := &Pool{}
	p.opts.Store(&opts)
	return p
}

// SetOptions replaces the active options (e.g. on config reload).
func (p *Pool) SetOptions(opts Options) { p.opts.Store(&opts) }

// Options returns the active options.
func (p *Pool) Options() Options { return *p.opts.Load() }

// Metric returns the Metric for key, creating it on first use.
func (p *Pool) Metric(key string) *Metric {
	if v, ok := p.metrics.Load(key); ok {
		return v.(*Metric)
	}
	actual, _ := p.metrics.LoadOrStore(key, &Metric{})
	return actual.(*Metric)
}

// Snapshot returns a read-only view for key, and whether it exists.
func (p *Pool) Snapshot(key string) (Snapshot, bool) {
	v, ok := p.metrics.Load(key)
	if !ok {
		return Snapshot{}, false
	}
	return v.(*Metric).Snapshot(p.Options()), true
}

// AddInflight adjusts the in-flight counter for key.
func (p *Pool) AddInflight(key string, delta int64) { p.Metric(key).AddInflight(delta) }

// RecordSuccess feeds a successful observation for key.
func (p *Pool) RecordSuccess(key string, latency time.Duration) {
	p.Metric(key).RecordSuccess(latency, p.Options())
}

// RecordFailure feeds a failed observation for key.
func (p *Pool) RecordFailure(key string) { p.Metric(key).RecordFailure(p.Options()) }

// Pick selects the best key from candidates using Power-of-Two-Choices: it
// samples two distinct candidates and returns the lower-cost one. seed maps a
// key to an external cold-start latency hint in ms (return 0 for none); it may
// be nil. Returns "" only when candidates is empty.
func (p *Pool) Pick(candidates []string, seed func(key string) float64) string {
	switch len(candidates) {
	case 0:
		return ""
	case 1:
		return candidates[0]
	}

	i := rand.IntN(len(candidates))
	j := rand.IntN(len(candidates) - 1)
	if j >= i {
		j++
	}
	a, b := candidates[i], candidates[j]
	if p.costOf(a, seed) <= p.costOf(b, seed) {
		return a
	}
	return b
}

func (p *Pool) costOf(key string, seed func(key string) float64) float64 {
	var s float64
	if seed != nil {
		s = seed(key)
	}
	return p.Metric(key).Cost(s, p.Options())
}
