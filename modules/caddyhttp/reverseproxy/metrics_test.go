package reverseproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"go.uber.org/zap"
)

func TestTrackActiveStreamRecordsLifecycleAndBytes(t *testing.T) {
	const upstream = "127.0.0.1:7443"

	// Use fresh metric vectors for deterministic assertions in this unit test.
	reverseProxyMetrics.streamsActive = prometheus.NewGaugeVec(prometheus.GaugeOpts{}, []string{"upstream"})
	reverseProxyMetrics.streamsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{}, []string{"upstream", "result"})
	reverseProxyMetrics.streamDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{}, []string{"upstream", "result"})
	reverseProxyMetrics.streamBytes = prometheus.NewCounterVec(prometheus.CounterOpts{}, []string{"upstream", "direction"})

	finish := trackActiveStream(upstream)

	if got := testutil.ToFloat64(reverseProxyMetrics.streamsActive.WithLabelValues(upstream)); got != 1 {
		t.Fatalf("active streams = %v, want 1", got)
	}

	finish("closed", 150*time.Millisecond, 1234, 4321)

	if got := testutil.ToFloat64(reverseProxyMetrics.streamsActive.WithLabelValues(upstream)); got != 0 {
		t.Fatalf("active streams = %v, want 0", got)
	}
	if got := testutil.ToFloat64(reverseProxyMetrics.streamsTotal.WithLabelValues(upstream, "closed")); got != 1 {
		t.Fatalf("streams_total closed = %v, want 1", got)
	}
	if got := testutil.ToFloat64(reverseProxyMetrics.streamBytes.WithLabelValues(upstream, "to_upstream")); got != 1234 {
		t.Fatalf("bytes to_upstream = %v, want 1234", got)
	}
	if got := testutil.ToFloat64(reverseProxyMetrics.streamBytes.WithLabelValues(upstream, "from_upstream")); got != 4321 {
		t.Fatalf("bytes from_upstream = %v, want 4321", got)
	}

	// A second finish call should be ignored by the once guard.
	finish("error", 1*time.Second, 111, 222)
	if got := testutil.ToFloat64(reverseProxyMetrics.streamsTotal.WithLabelValues(upstream, "error")); got != 0 {
		t.Fatalf("streams_total error = %v, want 0", got)
	}
}

func TestTrackActiveStreamDoesNotCountZeroBytes(t *testing.T) {
	const upstream = "127.0.0.1:9000"

	reverseProxyMetrics.streamsActive = prometheus.NewGaugeVec(prometheus.GaugeOpts{}, []string{"upstream"})
	reverseProxyMetrics.streamsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{}, []string{"upstream", "result"})
	reverseProxyMetrics.streamDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{}, []string{"upstream", "result"})
	reverseProxyMetrics.streamBytes = prometheus.NewCounterVec(prometheus.CounterOpts{}, []string{"upstream", "direction"})

	trackActiveStream(upstream)("timeout", 250*time.Millisecond, 0, 0)

	if got := testutil.ToFloat64(reverseProxyMetrics.streamBytes.WithLabelValues(upstream, "to_upstream")); got != 0 {
		t.Fatalf("bytes to_upstream = %v, want 0", got)
	}
	if got := testutil.ToFloat64(reverseProxyMetrics.streamBytes.WithLabelValues(upstream, "from_upstream")); got != 0 {
		t.Fatalf("bytes from_upstream = %v, want 0", got)
	}
	if got := testutil.ToFloat64(reverseProxyMetrics.streamsTotal.WithLabelValues(upstream, "timeout")); got != 1 {
		t.Fatalf("streams_total timeout = %v, want 1", got)
	}
}

func TestUpstreamRequestMetrics(t *testing.T) {
	initReverseProxyMetrics(&Handler{logger: zap.NewNop()}, prometheus.NewRegistry())

	entered, release := make(chan struct{}), make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/abort":
			panic(http.ErrAbortHandler)
		case "/block":
			close(entered)
			<-release
		}
	}))
	defer backend.Close()

	upstream := backend.Listener.Addr().String()
	h := minimalHandler(0, &Upstream{Host: new(Host), Dial: upstream})
	h.Transport = testTransport{&http.Transport{}}
	serve := func(path string) {
		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil))
		_ = h.ServeHTTP(httptest.NewRecorder(), req, nil)
	}
	inFlight := func() float64 {
		return testutil.ToFloat64(reverseProxyMetrics.requestsInFlight.WithLabelValues(upstream))
	}

	serve("/")
	serve("/missing")
	serve("/missing")
	serve("/abort")

	done := make(chan struct{})
	go func() {
		defer close(done)
		serve("/block")
	}()
	<-entered
	if got := inFlight(); got != 1 {
		t.Errorf("requests in flight = %v, want 1", got)
	}
	close(release)
	<-done
	if got := inFlight(); got != 0 {
		t.Errorf("requests in flight = %v, want 0", got)
	}

	// the aborted request counts as a request, but has no response
	if got := testutil.ToFloat64(reverseProxyMetrics.requestsTotal.WithLabelValues(upstream)); got != 5 {
		t.Errorf("requests = %v, want 5", got)
	}
	for code, want := range map[string]float64{"200": 2, "404": 2, "502": 0} {
		if got := testutil.ToFloat64(reverseProxyMetrics.responsesTotal.WithLabelValues(upstream, code)); got != want {
			t.Errorf("responses with code %s = %v, want %v", code, got, want)
		}
	}
	for status, want := range map[string]uint64{"2xx": 2, "4xx": 2} {
		var m dto.Metric
		if err := reverseProxyMetrics.requestDuration.WithLabelValues(upstream, status).(prometheus.Histogram).Write(&m); err != nil {
			t.Fatal(err)
		}
		if got := m.GetHistogram().GetSampleCount(); got != want {
			t.Errorf("durations with status %s = %v, want %v", status, got, want)
		}
	}
}
