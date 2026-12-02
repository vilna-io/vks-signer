package bootstrap

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// poolCollector exposes pgx pool utilization, acquisition duration, and waits.
type poolCollector struct {
	pool *pgxpool.Pool

	acquiredConns          *prometheus.Desc
	idleConns              *prometheus.Desc
	totalConns             *prometheus.Desc
	maxConns               *prometheus.Desc
	acquireCount           *prometheus.Desc
	acquireDurationSeconds *prometheus.Desc
	canceledAcquireCount   *prometheus.Desc
	emptyAcquireCount      *prometheus.Desc
}

// newPoolCollector builds a collector over pool. It is registered once, by
// NewPool, over the registry the caller's own metrics server already
// serves — there is no default registry in play here either.
func newPoolCollector(pool *pgxpool.Pool) *poolCollector {
	fqName := func(name string) string { return prometheus.BuildFQName("pgx", "pool", name) }

	return &poolCollector{
		pool: pool,
		acquiredConns: prometheus.NewDesc(fqName("acquired_connections"),
			"Number of connections currently acquired (checked out) from the pool.", nil, nil),
		idleConns: prometheus.NewDesc(fqName("idle_connections"),
			"Number of idle connections in the pool.", nil, nil),
		totalConns: prometheus.NewDesc(fqName("total_connections"),
			"Total number of connections currently in the pool.", nil, nil),
		maxConns: prometheus.NewDesc(fqName("max_connections"),
			"Maximum number of connections allowed in the pool.", nil, nil),
		acquireCount: prometheus.NewDesc(fqName("acquire_total"),
			"Cumulative count of successful acquires from the pool.", nil, nil),
		acquireDurationSeconds: prometheus.NewDesc(fqName("acquire_duration_seconds_total"),
			"Cumulative time spent in successful acquires from the pool, in seconds.", nil, nil),
		canceledAcquireCount: prometheus.NewDesc(fqName("canceled_acquire_total"),
			"Cumulative count of acquires canceled by the caller's own context.", nil, nil),
		emptyAcquireCount: prometheus.NewDesc(fqName("empty_acquire_total"),
			"Cumulative count of acquires that waited because the pool was empty.", nil, nil),
	}
}

// Describe implements prometheus.Collector.
func (c *poolCollector) Describe(descs chan<- *prometheus.Desc) {
	descs <- c.acquiredConns
	descs <- c.idleConns
	descs <- c.totalConns
	descs <- c.maxConns
	descs <- c.acquireCount
	descs <- c.acquireDurationSeconds
	descs <- c.canceledAcquireCount
	descs <- c.emptyAcquireCount
}

// Collect implements prometheus.Collector, reading pool.Stat() once per
// scrape -- the same live counters WarnIfPoolUndersized/WarnIfPoolUnreachable
// compare against at boot, now visible over the life of the process.
func (c *poolCollector) Collect(metrics chan<- prometheus.Metric) {
	stat := c.pool.Stat()

	metrics <- prometheus.MustNewConstMetric(c.acquiredConns, prometheus.GaugeValue, float64(stat.AcquiredConns()))
	metrics <- prometheus.MustNewConstMetric(c.idleConns, prometheus.GaugeValue, float64(stat.IdleConns()))
	metrics <- prometheus.MustNewConstMetric(c.totalConns, prometheus.GaugeValue, float64(stat.TotalConns()))
	metrics <- prometheus.MustNewConstMetric(c.maxConns, prometheus.GaugeValue, float64(stat.MaxConns()))
	metrics <- prometheus.MustNewConstMetric(c.acquireCount, prometheus.CounterValue, float64(stat.AcquireCount()))
	metrics <- prometheus.MustNewConstMetric(
		c.acquireDurationSeconds, prometheus.CounterValue, stat.AcquireDuration().Seconds())
	metrics <- prometheus.MustNewConstMetric(
		c.canceledAcquireCount, prometheus.CounterValue, float64(stat.CanceledAcquireCount()))
	metrics <- prometheus.MustNewConstMetric(
		c.emptyAcquireCount, prometheus.CounterValue, float64(stat.EmptyAcquireCount()))
}
