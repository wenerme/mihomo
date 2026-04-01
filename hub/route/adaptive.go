package route

import (
	"context"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

func adaptiveRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getAdaptiveMetrics)
	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseProxyName, findProxyByNameForAdaptive)
		r.Get("/", getProxyAdaptiveMetrics)
	})
	return r
}

type AdaptiveMetrics struct {
	Latency        float64 `json:"latency"`
	FailureRate    float64 `json:"failureRate"`
	EffFailureRate float64 `json:"effFailureRate"`
	Jitter         float64 `json:"jitter"`
	Inflight       int64   `json:"inflight"`
	Samples        int     `json:"samples"`
	Cost           float64 `json:"cost"`
}

func toAdaptiveMetrics(s outboundgroup.AdaptiveSnapshot) *AdaptiveMetrics {
	return &AdaptiveMetrics{
		Latency:        s.Latency,
		FailureRate:    s.FailureRate,
		EffFailureRate: s.EffFailureRate,
		Jitter:         s.Jitter,
		Inflight:       s.Inflight,
		Samples:        s.Samples,
		Cost:           s.Cost,
	}
}

func getAdaptiveMetrics(w http.ResponseWriter, r *http.Request) {
	proxies := tunnel.Proxies()
	result := make(map[string]*AdaptiveMetrics)

	for name := range proxies {
		if s, ok := outboundgroup.GetProxyAdaptiveSnapshot(name); ok && s.Samples > 0 {
			result[name] = toAdaptiveMetrics(s)
		}
	}

	opts := outboundgroup.GetAdaptiveOptions()
	render.JSON(w, r, render.M{
		"options": render.M{
			"sampleWindow":    opts.SampleWindow,
			"latencyAlpha":    opts.LatencyAlpha,
			"failureWeight":   opts.FailureWeight,
			"jitterWeight":    opts.JitterWeight,
			"failureAlpha":    opts.FailureAlpha,
			"failureDecayTau": opts.FailureDecayTau,
			"seedLatencyMs":   opts.SeedLatencyMs,
		},
		"proxies": result,
	})
}

func findProxyByNameForAdaptive(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Context().Value(CtxKeyProxyName).(string)
		proxies := tunnel.Proxies()
		_, exist := proxies[name]
		if !exist {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		ctx := context.WithValue(r.Context(), CtxKeyProxyName, name)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func getProxyAdaptiveMetrics(w http.ResponseWriter, r *http.Request) {
	name := r.Context().Value(CtxKeyProxyName).(string)
	s, ok := outboundgroup.GetProxyAdaptiveSnapshot(name)
	if !ok {
		render.JSON(w, r, &AdaptiveMetrics{})
		return
	}
	render.JSON(w, r, toAdaptiveMetrics(s))
}
