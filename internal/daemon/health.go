package daemon

import (
	"context"
	"strings"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/dnsproxy"
	"github.com/Bob-Nixkoenner/the_shunt/internal/health"
	"github.com/Bob-Nixkoenner/the_shunt/internal/stats"
	"github.com/Bob-Nixkoenner/the_shunt/internal/tunnel"
	"github.com/miekg/dns"
)

// checkHealth feeds every tunnel's counters to its health monitor and,
// for tunnels in use, sends one DNS query through the tunnel's own DNS
// route (also encrypted upstreams), which gives the latency. Runs outside
// d.mu: a probe may take seconds.
func (d *Daemon) checkHealth() {
	type job struct {
		name string
		mon  *health.Monitor
		ups  []dnsproxy.Upstream
		hs   time.Time
		rx   int64
		tx   int64
		ok   bool
		wg   bool // WireGuard straight over the network (not inside another tunnel)
	}
	d.mu.Lock()
	if d.healthBusy {
		d.mu.Unlock()
		return
	}
	d.healthBusy = true
	if d.health == nil {
		d.health = map[string]*health.Monitor{}
	}
	if d.book == nil {
		b, err := stats.Open(d.statsPath())
		if err != nil {
			d.Log.Warn("traffic statistics off", "err", err)
			b, _ = stats.Open("") // count in memory
		}
		d.book = b
	}
	book, proxy := d.book, d.proxy
	wc, countWays := d.Backend.(WayCounter)
	countWays = countWays && d.plan != nil
	var waysIf []string
	if countWays {
		waysIf = waysIfaces(d.plan)
	}
	direct := d.dnsUps["direct"]
	var jobs []job
	var endpoints []string // of all tunnel peers, for the defense's never-block list
	for name, t := range d.tunnels {
		if _, isTor := t.(tunnel.TorStatus); isTor {
			continue // no peers to look at; its status is the bootstrap
		}
		m := d.health[name]
		if m == nil {
			m = &health.Monitor{}
			d.health[name] = m
		}
		j := job{name: name, mon: m, ups: d.dnsUps["tunnel:"+name]}
		if d.cfg != nil {
			tc := d.cfg.Tunnels[name]
			j.wg = !tc.IsOpenVPN() && !tc.IsTailscale() && !tc.IsTor() && !strings.HasPrefix(tc.Via, "tunnel:")
		}
		if peers, err := t.Status(); err == nil {
			j.ok = true
			for _, p := range peers {
				if p.Endpoint != "" {
					endpoints = append(endpoints, p.Endpoint)
				}
				if p.LastHandshake.After(j.hs) {
					j.hs = p.LastHandshake
				}
				j.rx += p.RxBytes
				j.tx += p.TxBytes
			}
		}
		jobs = append(jobs, j)
	}
	for name := range d.health { // removed tunnels
		if _, ok := d.tunnels[name]; !ok {
			delete(d.health, name)
			book.Forget(name)
		}
	}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.healthBusy = false
		d.mu.Unlock()
	}()

	d.defenseTunnelPeers(endpoints)
	if countWays {
		d.countWays(wc, book, waysIf, endpointAddrs(endpoints), time.Now())
	}
	if proxy != nil {
		book.ObserveDNS(int64(proxy.FilterStats().Blocked), time.Now())
	}
	wgWorks := false // some WireGuard tunnel gets through on this network
	for _, j := range jobs {
		wgWorks = wgWorks || (j.wg && time.Since(j.hs) < health.HandshakeFresh)
	}
	for _, j := range jobs {
		now := time.Now()
		before := j.mon.Report(now).State
		if j.ok {
			j.mon.Observe(j.hs, j.rx, j.tx, now)
			book.Observe(j.name, j.rx, j.tx, now)
		}
		if j.mon.Active(now) && len(j.ups) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			q := new(dns.Msg)
			q.SetQuestion(".", dns.TypeNS)
			start := time.Now()
			_, err := j.ups[0].Exchange(ctx, q)
			cancel()
			j.mon.Probed(time.Since(start), err)
		}
		if j.wg && j.mon.Silent(now) {
			// the network's fault? only if it works for others: the DNS of
			// the direct route answers
			j.mon.NetworkWorks(!wgWorks && answers(direct), time.Now())
		}
		r := j.mon.Report(time.Now())
		if r.State != before && before != health.Unknown {
			d.Log.Info("tunnel health", "tunnel", j.name, "state", r.State, "latency_ms", r.LatencyMs, "was", before)
		}
		if j.mon.ShouldReconnect(time.Now()) {
			// the watchdog re-resolves stale endpoints and re-creates dead
			// tunnels; make it run now
			d.Log.Warn("tunnel gets no answers", "tunnel", j.name)
			d.mu.Lock()
			d.watchdogLocked()
			d.mu.Unlock()
		}
	}
}

// answers: the first DNS server answers a query.
func answers(ups []dnsproxy.Upstream) bool {
	if len(ups) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeNS)
	_, err := ups[0].Exchange(ctx, q)
	return err == nil
}

// healthReport returns the report of a tunnel, or nil (d.mu held).
func (d *Daemon) healthReport(name string) *health.Report {
	if m := d.health[name]; m != nil {
		r := m.Report(time.Now())
		return &r
	}
	return nil
}

// selfCgroup is the group root for a reload from the API (reload keeps the
// plan's root once there is a plan).
func (d *Daemon) selfCgroup() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.plan.CgroupRoot
}

// endPassIfDue rebuilds the normal plan once a pass has run out.
func (d *Daemon) endPassIfDue(self string) {
	d.mu.Lock()
	due := d.passing && !d.ov.Passing(time.Now())
	d.mu.Unlock()
	if !due {
		return
	}
	if err := d.reload(self); err != nil {
		d.Log.Error("ending the pass failed, retrying", "err", err)
	}
}
