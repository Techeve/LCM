package router_test

import (
	"io"
	"regexp"
	"sort"
	"strings"
	"testing"

	"LCM/internal/api/middlewares"
	"LCM/internal/api/router"
)

var docParam = regexp.MustCompile(`\{\w+\}`)

// Jede schreibende Route ist in der öffentlichen Demo entweder gesperrt oder
// steht ausdrücklich in der Liste der erlaubten. Eine neue Route, die die
// Sperre nicht trifft, scheitert hier, bis jemand sie einordnet.
func TestOeffentlicheDemoStuftJedeSchreibendeRouteEin(t *testing.T) {
	open := map[string]bool{}
	for _, route := range middlewares.DemoOpenRoutes() {
		open[reParam.ReplaceAllString(route, "{$1}")] = true
	}
	routes := routerRouten(t)

	var problems []string
	for route := range routes {
		method, path, _ := strings.Cut(route, " ")
		if method == "GET" || method == "HEAD" {
			continue
		}
		blocked := middlewares.DemoBlocked(method, docParam.ReplaceAllString(path, "7"))
		switch {
		case !blocked && !open[route]:
			problems = append(problems, "in der Demo nicht eingestuft: "+route)
		case blocked && open[route]:
			problems = append(problems, "als frei eingestuft, aber gesperrt: "+route)
		}
	}
	for route := range open {
		if !routes[route] {
			problems = append(problems, "als frei eingestuft, aber keine Route: "+route)
		}
	}
	sort.Strings(problems)
	for _, problem := range problems {
		t.Error(problem)
	}
}

// Die Sperre greift vor dem Routing und auch für den Administrator der Demo;
// die Arbeit an den Demo-Daten bleibt frei.
func TestOeffentlicheDemoSperrtDieInstanz(t *testing.T) {
	demo, _ := buildTestApp(t, 0, nil, func(d *router.Deps) { d.DemoPublic = true })
	admin := loginToken(t, demo, "admin", "test-admin-passwort")
	requests := []struct {
		method, path, body string
		blocked            bool
	}{
		{"PUT", "/api/v1/system/network/ui", `{}`, true},
		{"POST", "/api/v1/system/tls/certificates", "", true},
		{"POST", "/api/v1/system/acme/issue", "", true},
		{"POST", "/api/v1/system/update-check", "", true},
		{"POST", "/api/v1/servers/routeros", `{}`, true},
		{"POST", "/api/v1/apps", `{"name":"x","latest_source":"http://example.org"}`, true},
		{"POST", "/api/v1/server-groups/create", `{"name":"Probe"}`, false},
		{"GET", "/api/v1/settings/global", "", false},
	}
	for _, rq := range requests {
		resp := doRequest(t, demo, rq.method, rq.path, admin, rq.body)
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if got := strings.Contains(body, "demo.disabled"); got != rq.blocked {
			t.Errorf("%s %s in der Demo: %d %s", rq.method, rq.path, resp.StatusCode, body)
		}
	}
}
