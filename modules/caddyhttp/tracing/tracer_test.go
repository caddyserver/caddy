package tracing

import "testing"

func TestOpenTelemetryWrapper_newOpenTelemetryWrapper(t *testing.T) {
	isolateTracerProvider(t)

	var otw openTelemetryWrapper
	var err error

	if otw, err = newOpenTelemetryWrapper(
		"",
		nil,
	); err != nil {
		t.Errorf("newOpenTelemetryWrapper() error = %v", err)
		t.FailNow()
	}

	if otw.propagators == nil {
		t.Errorf("Propagators should not be empty")
	}
}
