// Package routeaudit holds one test: that every route this gateway serves has
// been classified.
//
// It lives in a package of its own because it has to import proxy, api and
// middleware at once, and api already imports middleware. A leaf package with
// nothing but a test in it cannot create a cycle.
package routeaudit

import (
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/vsay/vsay-auth/internal/api"
	"github.com/vsay/vsay-auth/internal/middleware"
	"github.com/vsay/vsay-auth/internal/proxy"
)

// noop stands in for every middleware. The test is about which routes exist,
// not about what guards them.
func noop(c *gin.Context) { c.Next() }

// registeredRoutes builds the real router and reports every route on it.
//
// Every Register function is called, including the two the existing coverage
// test leaves out. Handlers are nil: registration only takes method values
// off them, it never calls one.
func registeredRoutes(t *testing.T) []gin.RouteInfo {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()

	p := &proxy.Proxy{}

	// Root-level, unauthenticated.
	proxy.RegisterPublicProxyRoutes(router, p, nil)

	apiGroup := router.Group("/api")

	// vsay-auth's own routes.
	api.RegisterAuthRoutes(apiGroup, nil, noop)
	api.RegisterLicenseRoutes(apiGroup, nil, noop)
	api.RegisterOIDCRoutes(apiGroup, nil)
	api.RegisterUsersRoutes(apiGroup, nil, noop, noop)
	api.RegisterAdminRoutes(apiGroup, nil, noop, noop)
	api.RegisterGroupsRoutes(apiGroup, nil, noop, noop)
	api.RegisterEntraSyncRoutes(apiGroup.Group("", noop), nil)
	api.RegisterRolesRoutes(apiGroup, nil, noop, noop)
	api.RegisterAuditRoutes(apiGroup, nil, noop, noop)
	api.RegisterBrandingRoutes(apiGroup, nil, noop, noop)
	api.RegisterAPIKeysRoutes(apiGroup, nil, noop)
	api.RegisterMFASettingsRoutes(apiGroup, nil, noop, noop)
	api.RegisterOIDCSettingsRoutes(apiGroup, nil, noop, noop)

	// Everything proxied. All four, not the two the old test covered.
	proxy.RegisterProxyRoutes(apiGroup, p, noop)
	proxy.RegisterTunnelProxyRoutes(apiGroup, p, noop)
	proxy.RegisterLogManagerProxyRoutes(apiGroup, p, noop)

	routes := router.Routes()
	if len(routes) < 140 {
		t.Fatalf("only %d routes were registered; a Register call must have been "+
			"dropped from this test, which would then be checking almost nothing",
			len(routes))
	}
	return routes
}

// registeredInMain are routes cmd/server/main.go registers inline rather than
// through a Register function, so this test's router does not have them.
//
// Listed rather than dropped from the tables: they are real routes and they
// are all deliberately unauthenticated, so what they need is to be visible as
// a decision somebody made. None of them reaches the guard at all.
var registeredInMain = map[string]bool{
	"GET /health":                    true,
	"GET /ready":                     true,
	"GET /metrics":                   true,
	"GET /grpc-mode":                 true,
	"POST /internal/send-email":      true,
	"POST /internal/group-approvers": true,
}

// Every route is either classified or deliberately public.
//
// This is the assertion the old coverage test never made. It checked that
// backend routes had a proxy entry in front of them; it never asked whether a
// route carried any attribute at all, it skipped entirely when the sibling
// repository was absent, and it did not look at two of the four proxy
// registrations. So a route added with no permission was open to everyone and
// nothing anywhere said so.
//
// Now: add a route, and this fails until somebody decides what it is.
func TestEveryRouteIsClassified(t *testing.T) {
	var unclassified []string

	for _, r := range registeredRoutes(t) {
		if _, _, ok := middleware.NeedsFor(r.Method, r.Path); !ok {
			unclassified = append(unclassified, middleware.RouteKey(r.Method, r.Path))
		}
	}

	if len(unclassified) > 0 {
		sort.Strings(unclassified)
		t.Errorf("%d route(s) have no permission assigned. Add each to routeNeeds "+
			"in internal/middleware/routes.go, or to publicRoutes if it genuinely "+
			"needs none:\n  %s",
			len(unclassified), strings.Join(unclassified, "\n  "))
	}
}

// And nothing is classified that does not exist.
//
// A stale entry is not dangerous, but it is a lie about the surface: somebody
// reading the table to find out what this product exposes would be reading a
// route that was deleted. It also catches a path typed slightly wrong, which
// IS dangerous — the real route then falls through to default-deny and the
// feature stops working for everyone with a confusing message.
func TestNothingIsClassifiedThatDoesNotExist(t *testing.T) {
	live := map[string]bool{}
	for _, r := range registeredRoutes(t) {
		live[middleware.RouteKey(r.Method, r.Path)] = true
	}

	var stale []string
	for _, key := range middleware.ClassifiedRoutes() {
		if !live[key] && !registeredInMain[key] {
			stale = append(stale, key)
		}
	}

	if len(stale) > 0 {
		sort.Strings(stale)
		t.Errorf("%d classified route(s) are not registered anywhere. Either the "+
			"path is misspelt — in which case the real route is refused to "+
			"everybody — or the route was removed and its entry should go:\n  %s",
			len(stale), strings.Join(stale, "\n  "))
	}
}

// Every feature in the catalogue is reachable.
//
// A feature nothing maps to is a switch in the role builder that does
// nothing: an administrator sets it, saves, and the permission they granted
// has no effect anywhere. Silent and indistinguishable from a bug in the
// product.
func TestEveryFeatureGovernsSomething(t *testing.T) {
	used := map[string]bool{}
	for _, r := range registeredRoutes(t) {
		if feature, _, ok := middleware.NeedsFor(r.Method, r.Path); ok && feature != "" {
			used[feature] = true
		}
	}

	var orphans []string
	for _, f := range middleware.Features {
		// A feature declared PortalOnly governs a screen and no endpoint, and
		// says in the catalogue why. Three do. Anything else that governs
		// nothing is a switch an administrator can set with no effect.
		if !used[f.Key] && !f.PortalOnly {
			orphans = append(orphans, f.Key)
		}
	}

	if len(orphans) > 0 {
		sort.Strings(orphans)
		t.Errorf("%d feature(s) govern no route, so setting them in the role builder "+
			"would do nothing:\n  %s", len(orphans), strings.Join(orphans, "\n  "))
	}
}
