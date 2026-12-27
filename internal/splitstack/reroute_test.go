package splitstack

import "testing"

// A changed route applies to connections that are open: they are cut, so
// nothing keeps going the old way (direct, although the app is blocked now).
// Connections whose route stays the same keep running.
func TestRouteChangeCuts(t *testing.T) {
	home, work := newLabServer(t, "home", 1), newLabServer(t, "work", 2)
	cfg := func(def string, apps map[string]string, rules ...map[string]any) string {
		return js(map[string]any{"tunnels": []map[string]string{{"name": "home", "conf": home.conf}, {"name": "work", "conf": work.conf}},
			"default": def, "apps": apps, "rules": rules})
	}
	const web = "192.0.2.1:80"
	l := newRouteLab(t, cfg("direct", map[string]string{"other": "tunnel:work"}))
	app := l.want("default direct", web, "direct")
	other := l.as("other").want("app on a tunnel", web, "work")

	for _, s := range []struct {
		what, cfg, way string
	}{
		{"direct to block", cfg("direct", map[string]string{"app": "block", "other": "tunnel:work"}), "refused"},
		{"block to a tunnel", cfg("direct", map[string]string{"app": "tunnel:home", "other": "tunnel:work"}), "home"},
		{"tunnel to tunnel", cfg("direct", map[string]string{"app": "tunnel:work", "other": "tunnel:work"}), "work"},
		{"tunnel to the default", cfg("tunnel:home", map[string]string{"other": "tunnel:work"}), "home"},
		{"the default itself", cfg("direct", map[string]string{"other": "tunnel:work"}), "direct"},
		{"a new destination rule", cfg("direct", map[string]string{"other": "tunnel:work"}, map[string]any{"cidr": []string{"192.0.2.0/24"}, "route": "tunnel:home", "apps": []string{"app"}}), "home"},
	} {
		l.rules(s.cfg)
		if app != nil {
			l.cutSoon(s.what, app)
		}
		app = l.as("app").want(s.what, web, s.way)
		l.stays(s.what+", another app", other)
	}
	// the same settings again: nothing is cut
	l.rules(cfg("direct", map[string]string{"other": "tunnel:work"}, map[string]any{"cidr": []string{"192.0.2.0/24"}, "route": "tunnel:home", "apps": []string{"app"}}))
	l.stays("no change", app)
}

// Flows nobody routed (connections that came in through a tunnel) are not
// touched by a change of the rules.
func TestStaleNotRouted(t *testing.T) {
	l := newRouteLab(t, `{"default":"direct"}`)
	if l.e.stale(&flow{proto: 6}) {
		t.Error("an unrouted flow counts as stale")
	}
}
