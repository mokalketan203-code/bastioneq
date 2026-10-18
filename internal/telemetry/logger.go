package telemetry

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Level represents log severity.
type Level string

const (
	LevelDebug Level = "DEBUG"
	LevelInfo  Level = "INFO"
	LevelWarn  Level = "WARN"
	LevelError Level = "ERROR"
)

// Logger is a structured JSON logger with automated secret redaction.
type Logger struct {
	mu     sync.Mutex
	out    io.Writer
	level  Level
	fields map[string]interface{}
}

// LogEntry defines the schema for structured JSON logs.
type LogEntry struct {
	Timestamp     string                 `json:"timestamp"`
	Level         string                 `json:"level"`
	Message       string                 `json:"message"`
	CorrelationID string                 `json:"correlation_id,omitempty"`
	Fields        map[string]interface{} `json:"fields,omitempty"`
}

var sensitiveKeys = map[string]bool{
	"authorization": true,
	"cookie":        true,
	"x-api-key":     true,
	"password":      true,
	"jwt":           true,
	"token":         true,
	"secret":        true,
	"private_key":   true,
}

// NewLogger instantiates a structured logger.
func NewLogger(level string, out io.Writer) *Logger {
	if out == nil {
		out = os.Stdout
	}
	lvl := LevelInfo
	switch strings.ToLower(level) {
	case "debug":
		lvl = LevelDebug
	case "warn":
		lvl = LevelWarn
	case "error":
		lvl = LevelError
	}
	return &Logger{
		out:    out,
		level:  lvl,
		fields: make(map[string]interface{}),
	}
}

// With adds persistent contextual fields to a child logger.
func (l *Logger) With(key string, val interface{}) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()
	childFields := make(map[string]interface{}, len(l.fields)+1)
	for k, v := range l.fields {
		childFields[k] = v
	}
	childFields[key] = val
	return &Logger{
		out:    l.out,
		level:  l.level,
		fields: childFields,
	}
}

func levelPriority(lvl Level) int {
	switch lvl {
	case LevelDebug:
		return 1
	case LevelInfo:
		return 2
	case LevelWarn:
		return 3
	case LevelError:
		return 4
	default:
		return 2
	}
}

func (l *Logger) log(level Level, msg string, correlationID string, extra map[string]interface{}) {
	l.mu.Lock()
	if levelPriority(level) < levelPriority(l.level) {
		l.mu.Unlock()
		return
	}
	merged := make(map[string]interface{})
	for k, v := range l.fields {
		merged[k] = sanitize(k, v)
	}
	l.mu.Unlock()

	for k, v := range extra {
		merged[k] = sanitize(k, v)
	}

	entry := LogEntry{
		Timestamp:     time.Now().UTC().Format(time.RFC3339Nano),
		Level:         string(level),
		Message:       msg,
		CorrelationID: correlationID,
		Fields:        merged,
	}

	b, _ := json.Marshal(entry)
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.out, string(b))
}

func sanitize(key string, val interface{}) interface{} {
	if sensitiveKeys[strings.ToLower(key)] {
		return "[REDACTED]"
	}
	if str, ok := val.(string); ok {
		lower := strings.ToLower(str)
		if strings.HasPrefix(lower, "bearer ") {
			return "Bearer [REDACTED]"
		}
	}
	return val
}

// Info logs an informational message.
func (l *Logger) Info(msg string, fields ...interface{}) {
	l.log(LevelInfo, msg, "", toMap(fields...))
}

// Warn logs a warning message.
func (l *Logger) Warn(msg string, fields ...interface{}) {
	l.log(LevelWarn, msg, "", toMap(fields...))
}

// Error logs an error message.
func (l *Logger) Error(msg string, fields ...interface{}) {
	l.log(LevelError, msg, "", toMap(fields...))
}

// Debug logs a debug message if configured.
func (l *Logger) Debug(msg string, fields ...interface{}) {
	if l.level == LevelDebug {
		l.log(LevelDebug, msg, "", toMap(fields...))
	}
}

// LogWithCorrelation logs with a correlation ID.
func (l *Logger) LogWithCorrelation(level Level, msg string, corrID string, fields ...interface{}) {
	l.log(level, msg, corrID, toMap(fields...))
}

func toMap(fields ...interface{}) map[string]interface{} {
	m := make(map[string]interface{})
	for i := 0; i < len(fields)-1; i += 2 {
		k, ok := fields[i].(string)
		if ok {
			m[k] = fields[i+1]
		}
	}
	return m
}
