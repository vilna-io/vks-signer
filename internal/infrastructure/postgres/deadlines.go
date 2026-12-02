package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WithDeadlines wraps the complete tracer chain. pgxpool discovers acquisition
// hooks only on this outer tracer. Each operation owns its context and cancel;
// there is no shared mutable deadline state. Query lifetime includes Rows.Close
// (or QueryRow.Scan), and batch lifetime includes BatchResults.Close.
// Callers must still consume or close results and roll back failed transactions.
func WithDeadlines(delegate pgx.QueryTracer, acquire, query time.Duration) pgx.QueryTracer {
	return &deadlineTracer{delegate: delegate, acquire: acquire, query: query}
}

type deadlineTracer struct {
	delegate       pgx.QueryTracer
	acquire, query time.Duration
}

type deadlineKey uint8

const (
	acquireDeadline deadlineKey = iota
	queryDeadline
	batchDeadline
	copyDeadline
	prepareDeadline
)

func startDeadline(ctx context.Context, key deadlineKey, budget time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(ctx, budget)

	return context.WithValue(ctx, key, cancel)
}

func endDeadline(ctx context.Context, key deadlineKey) {
	if cancel, ok := ctx.Value(key).(context.CancelFunc); ok {
		cancel()
	}
}

func (t *deadlineTracer) TraceQueryStart(
	ctx context.Context,
	conn *pgx.Conn,
	data pgx.TraceQueryStartData,
) context.Context {
	ctx = startDeadline(ctx, queryDeadline, t.query)
	if t.delegate != nil {
		return t.delegate.TraceQueryStart(ctx, conn, data)
	}

	return ctx
}
func (t *deadlineTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	defer endDeadline(ctx, queryDeadline)
	if t.delegate != nil {
		t.delegate.TraceQueryEnd(ctx, conn, data)
	}
}

func (t *deadlineTracer) TraceBatchStart(
	ctx context.Context,
	conn *pgx.Conn,
	data pgx.TraceBatchStartData,
) context.Context {
	ctx = startDeadline(ctx, batchDeadline, t.query)
	if delegate, ok := t.delegate.(pgx.BatchTracer); ok {
		return delegate.TraceBatchStart(ctx, conn, data)
	}

	return ctx
}
func (t *deadlineTracer) TraceBatchEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchEndData) {
	defer endDeadline(ctx, batchDeadline)
	if delegate, ok := t.delegate.(pgx.BatchTracer); ok {
		delegate.TraceBatchEnd(ctx, conn, data)
	}
}

func (t *deadlineTracer) TraceCopyFromStart(
	ctx context.Context,
	conn *pgx.Conn,
	data pgx.TraceCopyFromStartData,
) context.Context {
	ctx = startDeadline(ctx, copyDeadline, t.query)
	if delegate, ok := t.delegate.(pgx.CopyFromTracer); ok {
		return delegate.TraceCopyFromStart(ctx, conn, data)
	}

	return ctx
}
func (t *deadlineTracer) TraceCopyFromEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceCopyFromEndData) {
	defer endDeadline(ctx, copyDeadline)
	if delegate, ok := t.delegate.(pgx.CopyFromTracer); ok {
		delegate.TraceCopyFromEnd(ctx, conn, data)
	}
}

func (t *deadlineTracer) TracePrepareStart(
	ctx context.Context,
	conn *pgx.Conn,
	data pgx.TracePrepareStartData,
) context.Context {
	ctx = startDeadline(ctx, prepareDeadline, t.query)
	if delegate, ok := t.delegate.(pgx.PrepareTracer); ok {
		return delegate.TracePrepareStart(ctx, conn, data)
	}

	return ctx
}
func (t *deadlineTracer) TracePrepareEnd(ctx context.Context, conn *pgx.Conn, data pgx.TracePrepareEndData) {
	defer endDeadline(ctx, prepareDeadline)
	if delegate, ok := t.delegate.(pgx.PrepareTracer); ok {
		delegate.TracePrepareEnd(ctx, conn, data)
	}
}

func (t *deadlineTracer) TraceBatchQuery(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchQueryData) {
	if delegate, ok := t.delegate.(pgx.BatchTracer); ok {
		delegate.TraceBatchQuery(ctx, conn, data)
	}
}

func (t *deadlineTracer) TraceAcquireStart(
	ctx context.Context,
	pool *pgxpool.Pool,
	data pgxpool.TraceAcquireStartData,
) context.Context {
	ctx = startDeadline(ctx, acquireDeadline, t.acquire)
	if delegate, ok := t.delegate.(pgxpool.AcquireTracer); ok {
		return delegate.TraceAcquireStart(ctx, pool, data)
	}

	return ctx
}
func (t *deadlineTracer) TraceAcquireEnd(ctx context.Context, pool *pgxpool.Pool, data pgxpool.TraceAcquireEndData) {
	defer endDeadline(ctx, acquireDeadline)
	if delegate, ok := t.delegate.(pgxpool.AcquireTracer); ok {
		delegate.TraceAcquireEnd(ctx, pool, data)
	}
}
func (t *deadlineTracer) TraceRelease(pool *pgxpool.Pool, data pgxpool.TraceReleaseData) {
	if delegate, ok := t.delegate.(pgxpool.ReleaseTracer); ok {
		delegate.TraceRelease(pool, data)
	}
}
func (t *deadlineTracer) TraceConnectStart(ctx context.Context, data pgx.TraceConnectStartData) context.Context {
	if delegate, ok := t.delegate.(pgx.ConnectTracer); ok {
		return delegate.TraceConnectStart(ctx, data)
	}

	return ctx
}
func (t *deadlineTracer) TraceConnectEnd(ctx context.Context, data pgx.TraceConnectEndData) {
	if delegate, ok := t.delegate.(pgx.ConnectTracer); ok {
		delegate.TraceConnectEnd(ctx, data)
	}
}
