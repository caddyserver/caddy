package logging

import (
	"encoding/json"
	"testing"
	"time"

	"go.uber.org/zap/zapcore"
)

func TestLogEncoderConfigLevelFormat(t *testing.T) {
	levelKey := "level"
	for i, tc := range []struct {
		levelFormat string
		wantLevel   string
	}{
		{levelFormat: "", wantLevel: "info"},
		{levelFormat: "lower", wantLevel: "info"},
		{levelFormat: "upper", wantLevel: "INFO"},
		{levelFormat: "unrecognized", wantLevel: "info"},
	} {
		lec := &LogEncoderConfig{LevelFormat: tc.levelFormat, LevelKey: &levelKey}
		enc := zapcore.NewJSONEncoder(lec.ZapcoreEncoderConfig())

		buf, err := enc.EncodeEntry(zapcore.Entry{
			Level:   zapcore.InfoLevel,
			Time:    time.Unix(0, 0),
			Message: "test",
		}, nil)
		if err != nil {
			buf.Free()
			t.Errorf("Test %d: encoding entry: %v", i, err)
			continue
		}
		var fields map[string]any
		err = json.Unmarshal(buf.Bytes(), &fields)
		buf.Free()
		if err != nil {
			t.Errorf("Test %d: decoding log entry: %v", i, err)
			continue
		}

		got, ok := fields[levelKey].(string)
		if !ok {
			t.Errorf("Test %d (level_format=%q): expected level field %q in log entry, got %v", i, tc.levelFormat, levelKey, fields)
			continue
		}
		if got != tc.wantLevel {
			t.Errorf("Test %d (level_format=%q): expected level %q, got %q", i, tc.levelFormat, tc.wantLevel, got)
		}
	}
}
