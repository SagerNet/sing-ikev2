package test

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
)

type testLogger struct {
	name    string
	access  sync.Mutex
	entries strings.Builder
}

func newTestLogger(t *testing.T, name string) *testLogger {
	testLog := &testLogger{name: name}
	t.Cleanup(func() {
		if !t.Failed() && os.Getenv("IKEV2_TEST_LOG") == "" {
			return
		}
		testLog.access.Lock()
		entries := testLog.entries.String()
		testLog.access.Unlock()
		if os.Getenv("IKEV2_TEST_LOG") != "full" {
			entries = boundedDiagnosticText(entries)
		}
		t.Logf("%s log:\n%s", testLog.name, entries)
	})
	return testLog
}

func (l *testLogger) write(level string, arguments []any) {
	message := F.ToString(arguments...)
	l.access.Lock()
	l.entries.WriteString(time.Now().UTC().Format("15:04:05.000"))
	l.entries.WriteByte(' ')
	l.entries.WriteString(level)
	l.entries.WriteByte(' ')
	l.entries.WriteString(message)
	l.entries.WriteByte('\n')
	l.access.Unlock()
}

func (l *testLogger) Trace(arguments ...any) {
	l.write("TRACE", arguments)
}

func (l *testLogger) Debug(arguments ...any) {
	l.write("DEBUG", arguments)
}

func (l *testLogger) Info(arguments ...any) {
	l.write("INFO", arguments)
}

func (l *testLogger) Warn(arguments ...any) {
	l.write("WARN", arguments)
}

func (l *testLogger) Error(arguments ...any) {
	l.write("ERROR", arguments)
}

func (l *testLogger) Fatal(arguments ...any) {
	l.write("FATAL", arguments)
}

func (l *testLogger) Panic(arguments ...any) {
	l.write("PANIC", arguments)
}

func (l *testLogger) TraceContext(_ context.Context, arguments ...any) {
	l.write("TRACE", arguments)
}

func (l *testLogger) DebugContext(_ context.Context, arguments ...any) {
	l.write("DEBUG", arguments)
}

func (l *testLogger) InfoContext(_ context.Context, arguments ...any) {
	l.write("INFO", arguments)
}

func (l *testLogger) WarnContext(_ context.Context, arguments ...any) {
	l.write("WARN", arguments)
}

func (l *testLogger) ErrorContext(_ context.Context, arguments ...any) {
	l.write("ERROR", arguments)
}

func (l *testLogger) FatalContext(_ context.Context, arguments ...any) {
	l.write("FATAL", arguments)
}

func (l *testLogger) PanicContext(_ context.Context, arguments ...any) {
	l.write("PANIC", arguments)
}

var _ logger.ContextLogger = (*testLogger)(nil)
