package reverseproxy

import (
	"errors"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
)

var reverseProxyMetrics = struct {
	once             sync.Once
	upstreamsHealthy *prometheus.GaugeVec
	streamsActive    *prometheus.GaugeVec
	streamsTotal     *prometheus.CounterVec
	streamDuration   *prometheus.HistogramVec
	streamBytes      *prometheus.CounterVec
	requestsInFlight *prometheus.GaugeVec
	requestsTotal    *prometheus.CounterVec
	responsesTotal   *prometheus.CounterVec
	requestDuration  *prometheus.HistogramVec
	logger           *zap.Logger
}{}

func initReverseProxyMetrics(handler *Handler, registry *prometheus.Registry) {
	const ns, sub = "caddy", "reverse_proxy"

	upstreamsLabels := []string{"upstream"}
	streamResultLabels := []string{"upstream", "result"}
	streamBytesLabels := []string{"upstream", "direction"}
	responseLabels := []string{"upstream", "code"}
	durationLabels := []string{"upstream", "status"}
	reverseProxyMetrics.once.Do(func() {
		reverseProxyMetrics.upstreamsHealthy = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "upstreams_healthy",
			Help:      "Health status of reverse proxy upstreams.",
		}, upstreamsLabels)
		reverseProxyMetrics.streamsActive = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "streams_active",
			Help:      "Number of currently active upgraded reverse proxy streams.",
		}, upstreamsLabels)
		reverseProxyMetrics.streamsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "streams_total",
			Help:      "Total number of upgraded reverse proxy streams by close result.",
		}, streamResultLabels)
		reverseProxyMetrics.streamDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "stream_duration_seconds",
			Help:      "Duration of upgraded reverse proxy streams by close result.",
			Buckets:   prometheus.DefBuckets,
		}, streamResultLabels)
		reverseProxyMetrics.streamBytes = prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "stream_bytes_total",
			Help:      "Total bytes proxied across upgraded reverse proxy streams.",
		}, streamBytesLabels)
		reverseProxyMetrics.requestsInFlight = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "upstream_requests_in_flight",
			Help:      "Number of requests currently being proxied to the upstream.",
		}, upstreamsLabels)
		reverseProxyMetrics.requestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "upstream_requests_total",
			Help:      "Total number of requests proxied to the upstream, including retries and those without a response.",
		}, upstreamsLabels)
		reverseProxyMetrics.responsesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "upstream_responses_total",
			Help:      "Total number of responses received from the upstream by status code.",
		}, responseLabels)
		reverseProxyMetrics.requestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: ns,
			Subsystem: sub,
			Name:      "upstream_duration_seconds",
			Help:      "Time until the response headers were received from the upstream by status class.",
			Buckets:   prometheus.DefBuckets,
		}, durationLabels)
	})

	// duplicate registration could happen if multiple sites with reverse proxy are configured; so ignore the error because
	// there's no good way to capture having multiple sites with reverse proxy. If this happens, the metrics will be
	// registered twice, but the second registration will be ignored.
	for _, collector := range []prometheus.Collector{
		reverseProxyMetrics.upstreamsHealthy,
		reverseProxyMetrics.streamsActive,
		reverseProxyMetrics.streamsTotal,
		reverseProxyMetrics.streamDuration,
		reverseProxyMetrics.streamBytes,
		reverseProxyMetrics.requestsInFlight,
		reverseProxyMetrics.requestsTotal,
		reverseProxyMetrics.responsesTotal,
		reverseProxyMetrics.requestDuration,
	} {
		if err := registry.Register(collector); err != nil &&
			!errors.Is(err, prometheus.AlreadyRegisteredError{
				ExistingCollector: collector,
				NewCollector:      collector,
			}) {
			panic(err)
		}
	}

	reverseProxyMetrics.logger = handler.logger.Named("reverse_proxy.metrics")
}

func trackActiveStream(upstream string) func(result string, duration time.Duration, toBackend, fromBackend int64) {
	labels := prometheus.Labels{"upstream": upstream}
	reverseProxyMetrics.streamsActive.With(labels).Inc()

	var once sync.Once
	return func(result string, duration time.Duration, toBackend, fromBackend int64) {
		once.Do(func() {
			reverseProxyMetrics.streamsActive.With(labels).Dec()
			reverseProxyMetrics.streamsTotal.WithLabelValues(upstream, result).Inc()
			reverseProxyMetrics.streamDuration.WithLabelValues(upstream, result).Observe(duration.Seconds())
			if toBackend > 0 {
				reverseProxyMetrics.streamBytes.WithLabelValues(upstream, "to_upstream").Add(float64(toBackend))
			}
			if fromBackend > 0 {
				reverseProxyMetrics.streamBytes.WithLabelValues(upstream, "from_upstream").Add(float64(fromBackend))
			}
		})
	}
}

// trackUpstreamRequest records the start of a request to
// the upstream and returns a function that records its end.
func trackUpstreamRequest(upstream string) (done func()) {
	if reverseProxyMetrics.requestsTotal == nil {
		return func() {} // the handler wasn't provisioned
	}
	reverseProxyMetrics.requestsTotal.WithLabelValues(upstream).Inc()
	inFlight := reverseProxyMetrics.requestsInFlight.WithLabelValues(upstream)
	inFlight.Inc()
	return inFlight.Dec
}

// recordUpstreamResponse records that the headers of a response with the
// status code were received from the upstream after the duration.
func recordUpstreamResponse(upstream string, status int, duration time.Duration) {
	if reverseProxyMetrics.responsesTotal == nil {
		return // the handler wasn't provisioned
	}
	reverseProxyMetrics.responsesTotal.WithLabelValues(upstream, strconv.Itoa(status)).Inc()
	reverseProxyMetrics.requestDuration.WithLabelValues(upstream, strconv.Itoa(status/100)+"xx").Observe(duration.Seconds())
}

type metricsUpstreamsHealthyUpdater struct {
	handler *Handler
}

func newMetricsUpstreamsHealthyUpdater(handler *Handler, ctx caddy.Context) *metricsUpstreamsHealthyUpdater {
	initReverseProxyMetrics(handler, ctx.GetMetricsRegistry())
	reverseProxyMetrics.upstreamsHealthy.Reset()

	return &metricsUpstreamsHealthyUpdater{handler}
}

func (m *metricsUpstreamsHealthyUpdater) init() {
	go func() {
		defer func() {
			if err := recover(); err != nil {
				if c := reverseProxyMetrics.logger.Check(zapcore.ErrorLevel, "upstreams healthy metrics updater panicked"); c != nil {
					c.Write(
						zap.Any("error", err),
						zap.ByteString("stack", debug.Stack()),
					)
				}
			}
		}()

		m.update()

		ticker := time.NewTicker(10 * time.Second)
		for {
			select {
			case <-ticker.C:
				m.update()
			case <-m.handler.ctx.Done():
				ticker.Stop()
				return
			}
		}
	}()
}

func (m *metricsUpstreamsHealthyUpdater) update() {
	for _, upstream := range m.handler.Upstreams {
		labels := prometheus.Labels{"upstream": upstream.Dial}

		gaugeValue := 0.0
		if upstream.Healthy() {
			gaugeValue = 1.0
		}

		reverseProxyMetrics.upstreamsHealthy.With(labels).Set(gaugeValue)
	}
}
