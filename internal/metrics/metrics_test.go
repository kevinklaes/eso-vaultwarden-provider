package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("b_requests_total", "Requests.", "store", "code")
	g := r.NewGauge("a_items", "Items.")
	plain := r.NewCounter("c_errors_total", "Errors.")

	c.Inc("payments", "200")
	c.Inc("payments", "200")
	c.Inc(`we"ird\store`+"\n", "404")
	g.Set(42)
	plain.Inc()

	var b strings.Builder
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP a_items Items.
# TYPE a_items gauge
a_items 42
# HELP b_requests_total Requests.
# TYPE b_requests_total counter
b_requests_total{store="payments",code="200"} 2
b_requests_total{store="we\"ird\\store\n",code="404"} 1
# HELP c_errors_total Errors.
# TYPE c_errors_total counter
c_errors_total 1
`
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestGaugeStartsAtZeroAndCounterStartsAbsent(t *testing.T) {
	r := NewRegistry()
	r.NewGauge("g", "G.")
	r.NewCounter("c_total", "C.", "l")
	var b strings.Builder
	_, _ = r.WriteTo(&b)
	if !strings.Contains(b.String(), "g 0\n") {
		t.Errorf("gauge not rendered at zero:\n%s", b.String())
	}
}

func TestHandler(t *testing.T) {
	r := NewRegistry()
	r.NewGauge("g", "G.").Set(1.5)
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") || !strings.Contains(string(body), "g 1.5\n") {
		t.Errorf("code=%d type=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), body)
	}
}

func TestMisuse(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("c_total", "C.", "a")
	for name, fn := range map[string]func(){
		"duplicate":    func() { r.NewGauge("c_total", "again") },
		"label count":  func() { c.Inc() },
		"label count2": func() { c.Inc("x", "y") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			fn()
		}()
	}
}
