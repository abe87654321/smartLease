package redact

import (
	"context"
	"fmt"
	"io"
	"log/slog"
)

// NewLogger returns a JSON slog logger whose handler redacts secrets. Use
// this constructor (or NewHandler) for every service logger.
func NewLogger(w io.Writer, opts *slog.HandlerOptions) *slog.Logger {
	return slog.New(NewHandler(slog.NewJSONHandler(w, opts)))
}

// NewHandler wraps next so messages and attribute values are scrubbed before
// reaching the underlying handler. Sensitive attribute keys are replaced with
// "[REDACTED]" regardless of value type; sensitive group names redact every
// attribute logged inside them.
func NewHandler(next slog.Handler) slog.Handler {
	if next == nil {
		next = slog.Default().Handler()
	}
	return &redactHandler{next: next}
}

type redactHandler struct {
	next           slog.Handler
	groupSensitive bool
}

func (h *redactHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, Redact(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(redactAttr(a, h.groupSensitive))
		return true
	})
	return h.next.Handle(ctx, nr)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = redactAttr(a, h.groupSensitive)
	}
	return &redactHandler{
		next:           h.next.WithAttrs(redacted),
		groupSensitive: h.groupSensitive,
	}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{
		next:           h.next.WithGroup(name),
		groupSensitive: h.groupSensitive || IsSensitiveKey(name),
	}
}

func redactAttr(a slog.Attr, force bool) slog.Attr {
	if force || IsSensitiveKey(a.Key) {
		return slog.String(a.Key, replacement)
	}
	v := a.Value
	if v.Kind() == slog.KindLogValuer {
		v = v.Resolve()
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Redact(v.String()))
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			return slog.String(a.Key, Redact(err.Error()))
		}
		return slog.String(a.Key, Redact(fmt.Sprintf("%+v", v.Any())))
	case slog.KindGroup:
		attrs := v.Group()
		out := make([]slog.Attr, len(attrs))
		for i, child := range attrs {
			out[i] = redactAttr(child, false)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}
