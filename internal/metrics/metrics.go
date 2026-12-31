// Package metrics is a very small Prometheus text-format exporter. It exists
// so the provider does not need the full Prometheus client library for a
// handful of counters and gauges.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Registry holds metrics and renders them in the Prometheus text format.
type Registry struct {
	mu      sync.Mutex
	metrics map[string]*metric
}

type metric struct {
	help   string
	kind   string // "counter" or "gauge"
	labels []string
	values map[string]float64 // key: rendered label set
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{metrics: map[string]*metric{}}
}

// Counter is a monotonically increasing value, optionally with labels.
type Counter struct {
	r    *Registry
	name string
}

// Gauge is a value that can go up and down.
type Gauge struct {
	r    *Registry
	name string
}

// NewCounter registers a counter. labels are the label names, in the order
// their values are later passed to Inc.
func (r *Registry) NewCounter(name, help string, labels ...string) *Counter {
	r.register(name, help, "counter", labels)
	return &Counter{r: r, name: name}
}

// NewGauge registers a gauge without labels and sets it to zero.
func (r *Registry) NewGauge(name, help string) *Gauge {
	r.register(name, help, "gauge", nil)
	g := &Gauge{r: r, name: name}
	g.Set(0)
	return g
}

func (r *Registry) register(name, help, kind string, labels []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.metrics[name]; dup {
		panic("metrics: duplicate metric " + name)
	}
	r.metrics[name] = &metric{help: help, kind: kind, labels: labels, values: map[string]float64{}}
}

// Inc adds one to the counter for the given label values.
func (c *Counter) Inc(labelValues ...string) {
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	m := c.r.metrics[c.name]
	if len(labelValues) != len(m.labels) {
		panic("metrics: wrong number of label values for " + c.name)
	}
	m.values[renderLabels(m.labels, labelValues)]++
}

// Set sets the gauge.
func (g *Gauge) Set(v float64) {
	g.r.mu.Lock()
	defer g.r.mu.Unlock()
	g.r.metrics[g.name].values[""] = v
}

func renderLabels(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n)
		b.WriteString(`="`)
		b.WriteString(escape(values[i]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func escape(s string) string { return escaper.Replace(s) }

// WriteTo renders all metrics, sorted by name.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, 0, len(r.metrics))
	for n := range r.metrics {
		names = append(names, n)
	}
	sort.Strings(names)
	var total int64
	for _, n := range names {
		m := r.metrics[n]
		c, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", n, m.help, n, m.kind)
		total += int64(c)
		if err != nil {
			return total, err
		}
		keys := make([]string, 0, len(m.values))
		for k := range m.values {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c, err := fmt.Fprintf(w, "%s%s %g\n", n, k, m.values[k])
			total += int64(c)
			if err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

// Handler serves the metrics over HTTP.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = r.WriteTo(w)
	})
}
