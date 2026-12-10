package bootstrap

import (
	"context"
	"log/slog"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// newSlogLogger is the logger handed to libraries that log through log/slog (the
// probe server): their lines are written by the process logger, so they are JSON
// on stderr with the same level, and a line a library writes is no different from
// one this process writes.
//
// The process logger is read at every record and not once at construction, because
// the probe server starts before InitLogger rebuilds it.
func newSlogLogger() *slog.Logger {
	return slog.New(slogHandler{derive: nil})
}

// slogHandler resolves zerolog's process logger on every call and applies the
// attributes and groups accumulated by WithAttrs and WithGroup.
type slogHandler struct {
	derive func(slog.Handler) slog.Handler
}

func (h slogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.bound().Enabled(ctx, level)
}

func (h slogHandler) Handle(ctx context.Context, rec slog.Record) error {
	return h.bound().Handle(ctx, rec) //nolint:wrapcheck // pass-through delegation to zerolog's handler
}

func (h slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return h.extend(func(base slog.Handler) slog.Handler { return base.WithAttrs(attrs) })
}

func (h slogHandler) WithGroup(name string) slog.Handler {
	return h.extend(func(base slog.Handler) slog.Handler { return base.WithGroup(name) })
}

func (h slogHandler) bound() slog.Handler {
	var base slog.Handler = zerolog.NewSlogHandler(log.Logger)

	if h.derive != nil {
		base = h.derive(base)
	}

	return base
}

func (h slogHandler) extend(step func(slog.Handler) slog.Handler) slog.Handler {
	prev := h.derive

	return slogHandler{derive: func(base slog.Handler) slog.Handler {
		if prev != nil {
			base = prev(base)
		}

		return step(base)
	}}
}
