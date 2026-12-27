package splitstack

import (
	"testing"
	"time"
)

// Destination rules of the app: an address range, with or without ports, to a
// tunnel. Blocked apps stay blocked (keep_block), panic and pass win.
func TestDestinationRule(t *testing.T) {
	home, work := newLabServer(t, "home", 1), newLabServer(t, "work", 2)
	const (
		box, printer, web = "192.168.178.20:80", "192.168.178.21:9100", "192.0.2.1:80"
		lan               = "192.168.178.0/24"
	)
	cfg := func(m map[string]any) string {
		m["tunnels"] = []map[string]string{{"name": "home", "conf": home.conf}, {"name": "work", "conf": work.conf}}
		return js(m)
	}
	rule := func(route string, more ...any) map[string]any {
		r := map[string]any{"cidr": []string{lan}, "route": route, "keep_block": true}
		for i := 0; i < len(more); i += 2 {
			r[more[i].(string)] = more[i+1]
		}
		return r
	}
	rules := func(rs ...map[string]any) []map[string]any { return rs }
	apps := map[string]string{"stop": "block", "wifi": "link:wifi", "work": "tunnel:work"}
	l := newRouteLab(t, cfg(map[string]any{"default": "direct", "apps": apps, "rules": rules(rule("tunnel:home"))}))
	l.e.SetNetwork("mobile", "")

	l.want("no rule for the app", box, "home")
	l.want("any port", printer, "home")
	l.want("outside the range", web, "direct")
	l.as("work").want("app on another tunnel", box, "home")
	l.want("app on another tunnel, elsewhere", web, "work")
	l.as("stop").want("blocked app", box, "refused")
	l.as("wifi").want("app only over Wi-Fi, on mobile data", box, "refused")
	l.e.SetNetwork("wifi", "")
	viaWifi := l.want("app only over Wi-Fi, on Wi-Fi", box, "home")
	l.e.SetNetwork("mobile", "")
	l.cutSoon("app only over Wi-Fi, Wi-Fi gone", viaWifi)

	// panic and pass
	l.as("app")
	c := l.want("before panic", box, "home")
	l.e.SetPanic(true)
	l.cutSoon("panic", c)
	l.want("panic", box, "refused")
	l.e.SetPanic(false)
	l.e.Pass(time.Minute)
	l.want("pass", box, "direct")
	l.e.Pass(0)
	l.want("after the pass", box, "home")

	// only one port; the other goes the app's way
	l.rules(cfg(map[string]any{"default": "direct", "apps": apps, "rules": rules(rule("tunnel:home", "ports", []string{"tcp/9100"}))}))
	l.want("the port", printer, "home")
	l.want("another port", box, "direct")
	l.want("the port elsewhere", "192.0.2.1:9100", "direct")

	// only some apps
	l.rules(cfg(map[string]any{"default": "tunnel:work", "apps": apps, "rules": rules(rule("tunnel:home", "apps", []string{"app"}))}))
	l.want("the named app", box, "home")
	l.as("other").want("another app", box, "work")

	// everything else blocked: a rule for all apps opens nothing, one that names the app does
	l.rules(cfg(map[string]any{"default": "block", "rules": rules(rule("tunnel:home"))}))
	l.as("app").want("default block", box, "refused")
	l.rules(cfg(map[string]any{"default": "block", "rules": rules(rule("tunnel:home", "apps", []string{"app"}))}))
	l.want("default block, named", box, "home")
	l.as("other").want("default block, not named", box, "refused")

	// an owner Android cannot name could be a blocked app
	l.rules(cfg(map[string]any{"default": "direct", "owner_unknown": "drop", "rules": rules(rule("tunnel:home"))}))
	l.as("").want("unknown owner, drop", box, "refused")
	l.rules(cfg(map[string]any{"default": "direct", "rules": rules(rule("tunnel:home"))}))
	l.want("unknown owner", box, "home")

	// without keep_block as on the desktop: the rule beats the app's route
	l.rules(cfg(map[string]any{"default": "direct", "apps": apps, "rules": rules(rule("tunnel:home", "keep_block", false))}))
	l.as("stop").want("desktop semantics", box, "home")
}
