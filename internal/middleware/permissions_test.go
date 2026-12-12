package middleware

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// may answers what the guard would answer, without a request.
func may(roleID, method, route string) bool {
	if IsPublicRoute(method, route) {
		return true
	}
	feature, want, classified := NeedsFor(method, route)
	if !classified {
		return false
	}
	return Resolve("tenant-1", roleID).Can(feature, want)
}

// ── The four built-ins must behave exactly as the four role strings did ───
//
// This change is meant to be invisible when it lands. These are the same
// properties the viewer guard was tested for, asserted through the new
// decision code, so the migration can be shown not to have lost any of them.

func TestAViewerStillChangesNothing(t *testing.T) {
	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/machines/:id/command"},
		{http.MethodPost, "/api/machines/:id/accounts"},
		{http.MethodPost, "/api/machines/:id/account-action"},
		{http.MethodPost, "/api/access-requests/:id/approve"},
		{http.MethodPost, "/api/fleet-config/upgrade-agents"},
		{http.MethodPut, "/api/privilege-policies/:id"},
		{http.MethodPut, "/api/app-control/settings"},
		{http.MethodDelete, "/api/machines/:id"},
		{http.MethodDelete, "/api/app-policies/:id"},
	} {
		if may(RoleIDViewer, tc.method, tc.route) {
			t.Errorf("a viewer may %s %s", tc.method, tc.route)
		}
	}
}

func TestAViewerStillReads(t *testing.T) {
	for _, route := range []string{
		"/api/machines", "/api/machines/:id", "/api/machines/:id/accounts",
		"/api/machines/:id/logs", "/api/machines/:id/applications",
	} {
		if !may(RoleIDViewer, http.MethodGet, route) {
			t.Errorf("a viewer cannot read %s, which is all the role is for", route)
		}
	}
}

// "Read-only" is not "GET only". A terminal, a remote desktop and a session
// takeover are all opened with GET, and each ends with somebody typing on a
// real machine. Judged by method alone these would be the one category a
// viewer kept.
func TestAViewerStillCannotOpenASessionOnAMachine(t *testing.T) {
	for _, route := range []string{
		"/api/terminal/:agent_id/ws",
		"/api/machines/:id/rdp/ws",
		"/api/machines/:id/remote-control/ws",
		"/api/machines/:id/rdp/file",
	} {
		if may(RoleIDViewer, http.MethodGet, route) {
			t.Errorf("a viewer can open %s — that is a keyboard on a managed machine", route)
		}
	}
}

func TestEverybodyCanStillSignInAndOut(t *testing.T) {
	for _, roleID := range []string{RoleIDViewer, RoleIDUser, RoleIDAdmin, RoleIDSuperAdmin} {
		for _, route := range []string{
			"/api/auth/login", "/api/auth/logout", "/api/auth/refresh",
			"/api/auth/change-password",
		} {
			if !may(roleID, http.MethodPost, route) {
				t.Errorf("%s cannot %s, so the role cannot be used at all", roleID, route)
			}
		}
		if !may(roleID, http.MethodGet, "/api/users/me") {
			t.Errorf("%s cannot read their own profile", roleID)
		}
	}
}

func TestAUserCanWorkButNotAdminister(t *testing.T) {
	if !may(RoleIDUser, http.MethodGet, "/api/terminal/:agent_id/ws") {
		t.Error("a user cannot open a terminal, which they could before")
	}
	if !may(RoleIDUser, http.MethodPost, "/api/access-requests") {
		t.Error("a user cannot raise an access request")
	}
	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/app-policies"},
		{http.MethodGet, "/api/users"},
		{http.MethodPost, "/api/groups"},
		{http.MethodPost, "/api/access-requests/:id/approve"},
		{http.MethodPut, "/api/fleet-config"},
	} {
		if may(RoleIDUser, tc.method, tc.route) {
			t.Errorf("a user may %s %s", tc.method, tc.route)
		}
	}
}

func TestAnAdministratorRunsTheOrganisationButNotTheInstallation(t *testing.T) {
	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/users"},
		{http.MethodPost, "/api/groups"},
		{http.MethodPost, "/api/app-policies"},
		{http.MethodPost, "/api/access-requests/:id/approve"},
		{http.MethodPut, "/api/fleet-config"},
	} {
		if !may(RoleIDAdmin, tc.method, tc.route) {
			t.Errorf("an administrator cannot %s %s", tc.method, tc.route)
		}
	}

	// Installation-wide settings stay with a super administrator, exactly as
	// superAdminMiddleware guarded them before.
	for _, tc := range []struct{ method, route string }{
		{http.MethodPut, "/api/admin/branding"},
		{http.MethodPut, "/api/admin/mfa-settings"},
		{http.MethodPut, "/api/admin/oidc-settings"},
		{http.MethodPost, "/api/admin/organizations"},
	} {
		if may(RoleIDAdmin, tc.method, tc.route) {
			t.Errorf("an administrator may %s %s, which was super-admin only", tc.method, tc.route)
		}
	}

	// Assigning a role: yes. Writing one: no — creating a role is the power
	// to grant any power.
	if !may(RoleIDAdmin, http.MethodPost, "/api/users/:id/roles") {
		t.Error("an administrator cannot assign a role")
	}
}

func TestASuperAdministratorMayDoAnything(t *testing.T) {
	for _, key := range ClassifiedRoutes() {
		method, route, ok := splitKey(key)
		if !ok {
			t.Fatalf("malformed route key %q", key)
		}
		if !may(RoleIDSuperAdmin, method, route) {
			t.Errorf("a super administrator may not %s", key)
		}
	}
}

// ── The manager level ─────────────────────────────────────────────────────

// Manager is the level the whole custom-role request turns on: "approves
// everybody's requests and changes nothing else" is not expressible as
// read/write.
func TestAnApproverApprovesAndNothingElse(t *testing.T) {
	approver := Permissions{
		FeatureMachines:        LevelViewer,
		FeatureApproveRequests: LevelManager,
		FeatureAppPolicies:     LevelViewer,
		FeatureAudit:           LevelViewer,
	}

	can := func(method, route string) bool {
		feature, want, ok := NeedsFor(method, route)
		return ok && approver.Can(feature, want)
	}

	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/access-requests/:id/approve"},
		{http.MethodPost, "/api/access-requests/:id/reject"},
		{http.MethodPost, "/api/access-requests/:id/revoke"},
		{http.MethodGet, "/api/access-requests"},
	} {
		if !can(tc.method, tc.route) {
			t.Errorf("the Approver cannot %s %s, which is the whole role", tc.method, tc.route)
		}
	}

	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/app-policies"},
		{http.MethodDelete, "/api/machines/:id"},
		{http.MethodGet, "/api/terminal/:agent_id/ws"},
		{http.MethodPost, "/api/machines/:id/command"},
		{http.MethodGet, "/api/users"},
	} {
		if can(tc.method, tc.route) {
			t.Errorf("the Approver may %s %s", tc.method, tc.route)
		}
	}
}

// Manager operates what exists; it does not create or delete.
func TestManagerOperatesButDoesNotCreateOrDelete(t *testing.T) {
	p := Permissions{FeatureAppPolicies: LevelManager, FeatureGroups: LevelManager}
	can := func(method, route string) bool {
		feature, want, ok := NeedsFor(method, route)
		return ok && p.Can(feature, want)
	}

	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/app-policies/simulate"},
		{http.MethodPut, "/api/app-control/settings"},
		{http.MethodPost, "/api/groups/:id/members"},
	} {
		if !can(tc.method, tc.route) {
			t.Errorf("a manager cannot %s %s", tc.method, tc.route)
		}
	}
	for _, tc := range []struct{ method, route string }{
		{http.MethodPost, "/api/app-policies"},
		{http.MethodDelete, "/api/app-policies/:id"},
		{http.MethodPost, "/api/groups"},
		{http.MethodDelete, "/api/groups/:id"},
	} {
		if can(tc.method, tc.route) {
			t.Errorf("a manager may %s %s — that is create or delete", tc.method, tc.route)
		}
	}
}

// ── Safety properties ─────────────────────────────────────────────────────

func TestAnUnclassifiedRouteIsRefusedToEverybody(t *testing.T) {
	for _, roleID := range []string{RoleIDViewer, RoleIDUser, RoleIDAdmin, RoleIDSuperAdmin} {
		if may(roleID, http.MethodPost, "/api/something/nobody/classified") {
			t.Errorf("%s may call an unclassified route", roleID)
		}
	}
	if may(RoleIDSuperAdmin, http.MethodPost, "") {
		t.Error("an unmatched route is allowed")
	}
}

// A role nobody recognises grants nothing — not "user", not "viewer". An
// unknown role is one that was deleted, renamed or typed wrong, and none of
// those is a reason to hand out access.
func TestAnUnknownRoleGrantsNothing(t *testing.T) {
	for _, route := range []string{"/api/machines", "/api/users"} {
		if may("approver-typo", http.MethodGet, route) {
			t.Errorf("an unknown role can read %s", route)
		}
	}
}

// A level this build does not understand grants nothing, so a typo in a
// stored role cannot grant access.
func TestAnUnknownLevelGrantsNothing(t *testing.T) {
	if got := ParseLevel("administrator"); got != LevelNone {
		t.Errorf("ParseLevel(\"administrator\") = %v, want none", got)
	}
	if got := ParseLevel(""); got != LevelNone {
		t.Errorf("ParseLevel(\"\") = %v, want none", got)
	}
}

// A stored role carrying a feature this build has dropped must not keep
// granting what that key used to mean.
func TestAStaleFeatureKeyIsDropped(t *testing.T) {
	cleaned := Permissions{
		FeatureMachines: LevelAdmin,
		"machines.ssh":  LevelAdmin, // renamed away at some point
	}.Clean()

	if _, ok := cleaned["machines.ssh"]; ok {
		t.Error("a feature key this build does not know survived Clean()")
	}
	if cleaned.Level(FeatureMachines) != LevelAdmin {
		t.Error("Clean() dropped a key that is still real")
	}
}

// Levels have to be ordered for the whole check to be a comparison.
func TestLevelsContainTheOnesBelowThem(t *testing.T) {
	p := Permissions{FeatureMachines: LevelManager}
	if !p.Can(FeatureMachines, LevelViewer) {
		t.Error("manager does not satisfy viewer")
	}
	if !p.Can(FeatureMachines, LevelManager) {
		t.Error("manager does not satisfy manager")
	}
	if p.Can(FeatureMachines, LevelAdmin) {
		t.Error("manager satisfies admin")
	}
}

// ── The catalogue ─────────────────────────────────────────────────────────

func TestEveryFeatureSaysWhatManagerMeans(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Features {
		if f.Name == "" || f.Group == "" {
			t.Errorf("feature %q has no name or group", f.Key)
		}
		if f.Manages == "" {
			t.Errorf("feature %q does not say what manager means, so somebody "+
				"choosing a level for it is guessing", f.Key)
		}
		if seen[f.Key] {
			t.Errorf("feature %q is in the catalogue twice", f.Key)
		}
		seen[f.Key] = true
	}
}

// The two permissions without which no role can ever be changed again.
func TestTheLockedFeaturesAreAdminOnSuperAdmin(t *testing.T) {
	super, ok := BuiltIn(RoleIDSuperAdmin)
	if !ok {
		t.Fatal("there is no Super Administrator built-in role")
	}
	for _, key := range LockedFeatures {
		if !KnownFeature(key) {
			t.Errorf("locked feature %q is not in the catalogue", key)
		}
		if super.Permissions.Level(key) != LevelAdmin {
			t.Errorf("the Super Administrator role does not hold admin on %q — "+
				"an organisation could be left unable to change any role", key)
		}
	}
}

func splitKey(key string) (method, route string, ok bool) {
	for i := 0; i < len(key); i++ {
		if key[i] == ' ' {
			return key[:i], key[i+1:], true
		}
	}
	return "", "", false
}

// The guard has to be reached from both authentication paths.
//
// It is called from AuthMiddleware because that is the one function every
// authenticated route passes through; a check that lives anywhere else is a
// check some route avoids. The API-key path needs it as much as the token
// path — otherwise the role is a property of the browser session rather than
// of the account, and the way around every permission here would be to make
// a key.
func TestTheGuardIsCalledFromEveryAuthenticatedPath(t *testing.T) {
	src, err := os.ReadFile("auth.go")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(src), "GuardPermissions(c,"); got < 2 {
		t.Errorf("GuardPermissions is called %d time(s) in auth.go; both the token "+
			"path and the API-key path need it", got)
	}
}

// The viewer role's name must not drift from what the agent backend spells.
//
// The two services declare it separately — different repositories, nothing in
// a build can compare them — so each pins its own to the literal. If the
// gateway ever renames it, vsay-agent-backend has to be changed by hand, and
// until it is, its second lock quietly stops being a lock.
func TestTheViewerRoleIdIsStillTheStringTheAgentBackendExpects(t *testing.T) {
	if RoleIDViewer != "viewer" {
		t.Errorf("RoleIDViewer = %q; vsay-agent-backend hardcodes \"viewer\"", RoleIDViewer)
	}
}
