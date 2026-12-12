package middleware

import (
	"net/http"
	"strings"
)

// The route table: what each endpoint is, and how much of it a caller needs.
//
// # Why a table and not a check per handler
//
// There are over a hundred and forty authenticated routes and more arrive
// every week. A permission written into each handler is correct until
// somebody adds a route and forgets, and that failure is silent and in the
// worst direction: the new thing is open to the people who were meant to have
// nothing. Stated here, in one place, a route nobody has classified is
// refused by default and a test fails the build naming it.
//
// # Keyed on the ROUTE, never the URL
//
// "GET /api/machines/:id" — the pattern gin matched, not the path the caller
// typed. A path value can then never be arranged to look like an entry on
// this list.
//
// # Safe methods are not automatically reads
//
// A WebSocket upgrade is a GET, and the three this product has each end with
// somebody typing on a real machine. An .rdp file is a GET that hands over a
// session. An export is a GET that copies the audit trail out. Those sit at
// the level the ACT needs, not the level the verb suggests.

// need is one row of the table.
type need struct {
	feature string
	level   Level
}

// publicRoutes are reachable without a permission check.
//
// Two kinds, and both are deliberate:
//
//   - Self-service: signing in, signing out, reading your own profile,
//     changing your own password, your own API keys. None of them is a change
//     to anything this product manages, and refusing them would mean a role
//     with no permissions could not even log in to be told so.
//   - Unauthenticated: agent enrolment and certificate endpoints, the OIDC
//     callbacks, health. These never reach the guard at all; they are listed
//     so the coverage test can confirm that is on purpose rather than an
//     omission.
var publicRoutes = map[string]bool{
	// Self-service.
	"POST /api/auth/login":           true,
	"POST /api/auth/signup":          true,
	"POST /api/auth/verify-otp":      true,
	"POST /api/auth/refresh":         true,
	"POST /api/auth/logout":          true,
	"POST /api/auth/select-tenant":   true,
	"POST /api/auth/change-password": true,
	"GET /api/users/me":              true,
	"GET /api/profile":               true,
	"GET /api/license/status":        true,
	"GET /api/api-keys":              true,
	"POST /api/api-keys":             true,
	"DELETE /api/api-keys/:id":       true,

	// Everybody's own dashboard. The handlers scope these to the machines the
	// caller can see; there is no fleet-wide variant behind them.
	"GET /api/dashboard/stats":           true,
	"GET /api/dashboard/recent-machines": true,
	"GET /api/dashboard/recent-activity": true,

	// Unauthenticated.
	"GET /server-cert":              true,
	"GET /ca-cert":                  true,
	"GET /ca-fingerprint":           true,
	"GET /agent/download/:filename": true,
	"GET /agent/install-macos.sh":   true,
	"POST /agent/sign-cert":         true,
	"POST /agent/logs":              true,
	"GET /grpc-mode":                true,
	"GET /health":                   true,
	"GET /ready":                    true,
	"GET /metrics":                  true,
	"GET /api/branding":             true,
	// The branding images, public for the same reason the branding is: they
	// are on the sign-in page, before anybody has a session.
	"GET /api/branding/logo":                true,
	"GET /api/branding/favicon":             true,
	"GET /api/oidc/providers":               true,
	"GET /api/backend/health":               true,
	"POST /internal/send-email":             true,
	"POST /internal/group-approvers":        true,
	"GET /api/auth/oidc/microsoft":          true,
	"GET /api/auth/oidc/microsoft/callback": true,
	"GET /api/auth/oidc/github":             true,
	"GET /api/auth/oidc/github/callback":    true,
}

// routeNeeds maps a route to the feature and level it requires.
var routeNeeds = map[string]need{
	// ── Machines ──────────────────────────────────────────────────────────
	"GET /api/machines":                    {FeatureMachines, LevelViewer},
	"GET /api/machines/:id":                {FeatureMachines, LevelViewer},
	"GET /api/machines/by-id/:id":          {FeatureMachines, LevelViewer},
	"POST /api/machines":                   {FeatureMachines, LevelAdmin},
	"DELETE /api/machines/:id":             {FeatureMachines, LevelAdmin},
	"POST /api/machines/:id/groups/add":    {FeatureMachines, LevelManager},
	"POST /api/machines/:id/groups/remove": {FeatureMachines, LevelManager},

	// A shell is total: there is nothing above manager here because there is
	// nothing a shell cannot already do.
	"GET /api/terminal/:agent_id/ws":    {FeatureMachineShell, LevelManager},
	"GET /api/terminal/sessions":        {FeatureSessions, LevelViewer},
	"DELETE /api/terminal/sessions/:id": {FeatureSessions, LevelManager},

	// Remote desktop and session takeover. The .rdp file is here and not
	// under "viewer" because downloading it IS connecting, a step later and
	// somewhere this product cannot see.
	"GET /api/machines/:id/rdp/ws":                {FeatureMachineRemote, LevelManager},
	"GET /api/machines/:id/rdp/file":              {FeatureMachineRemote, LevelManager},
	"GET /api/machines/:id/desktop/sessions":      {FeatureMachineRemote, LevelViewer},
	"POST /api/machines/:id/remote-control/start": {FeatureMachineRemote, LevelManager},
	"POST /api/machines/:id/remote-control/stop":  {FeatureMachineRemote, LevelManager},
	"GET /api/machines/:id/remote-control/ws":     {FeatureMachineRemote, LevelManager},
	"GET /api/machines/:id/remote-control/status": {FeatureMachineRemote, LevelViewer},

	"POST /api/machines/:id/command": {FeatureMachineCmd, LevelManager},

	"GET /api/machines/:id/accounts":        {FeatureAccounts, LevelViewer},
	"GET /api/accounts":                     {FeatureAccounts, LevelViewer},
	"POST /api/machines/:id/accounts/scan":  {FeatureAccounts, LevelManager},
	"POST /api/machines/:id/account-action": {FeatureAccounts, LevelManager},
	"POST /api/machines/:id/accounts":       {FeatureAccounts, LevelAdmin},

	"GET /api/machines/:id/applications":       {FeatureApplications, LevelViewer},
	"GET /api/applications/catalog":            {FeatureApplications, LevelViewer},
	"GET /api/applications/machines":           {FeatureApplications, LevelViewer},
	"POST /api/machines/:id/applications/scan": {FeatureApplications, LevelManager},
	"POST /api/applications/scan":              {FeatureApplications, LevelManager},

	"GET /api/machines/:id/logs":           {FeatureMachineLogs, LevelViewer},
	"GET /api/machines/:id/logs/search":    {FeatureMachineLogs, LevelViewer},
	"POST /api/machines/:id/logs/ship-now": {FeatureMachineLogs, LevelManager},

	"GET /api/machines/:id/sessions":        {FeatureSessions, LevelViewer},
	"GET /api/machines/:id/sessions/active": {FeatureSessions, LevelViewer},
	"GET /api/sessions/:id":                 {FeatureSessions, LevelViewer},
	"GET /api/machines/:id/recordings":      {FeatureSessions, LevelViewer},
	// A playback URL is the recording. Manager, not viewer, because the URL
	// outlives this product's own access check once it has been handed over.
	"GET /api/recordings/:id/url": {FeatureSessions, LevelManager},

	"GET /api/machines/:id/access/users":   {FeatureMachineAccess, LevelViewer},
	"GET /api/machines/:id/access-events":  {FeatureMachineAccess, LevelViewer},
	"POST /api/machines/:id/access/grant":  {FeatureMachineAccess, LevelManager},
	"POST /api/machines/:id/access/revoke": {FeatureMachineAccess, LevelManager},

	"GET /api/machines/:id/update-check": {FeatureAgentUpdate, LevelViewer},

	// Asking a machine to read its own details is operating it, so manager —
	// the same level as asking it to re-scan its accounts.
	"POST /api/machines/:id/device-info/scan": {FeatureMachines, LevelManager},
	"POST /api/machines/:id/update":           {FeatureAgentUpdate, LevelManager},

	// ── Policies ──────────────────────────────────────────────────────────
	"GET /api/app-policies":           {FeatureAppPolicies, LevelViewer},
	"GET /api/app-policies/:id":       {FeatureAppPolicies, LevelViewer},
	"GET /api/app-control/settings":   {FeatureAppPolicies, LevelViewer},
	"GET /api/app-control/events":     {FeatureAppPolicies, LevelViewer},
	"POST /api/app-policies/simulate": {FeatureAppPolicies, LevelManager},
	"PUT /api/app-control/settings":   {FeatureAppPolicies, LevelManager},
	"POST /api/app-policies":          {FeatureAppPolicies, LevelAdmin},
	"PUT /api/app-policies/:id":       {FeatureAppPolicies, LevelAdmin},
	"DELETE /api/app-policies/:id":    {FeatureAppPolicies, LevelAdmin},

	"GET /api/privilege-policies":           {FeaturePrivPolicies, LevelViewer},
	"GET /api/privilege-policies/:id":       {FeaturePrivPolicies, LevelViewer},
	"GET /api/privilege-control/settings":   {FeaturePrivPolicies, LevelViewer},
	"POST /api/privilege-policies/simulate": {FeaturePrivPolicies, LevelManager},
	"PUT /api/privilege-control/settings":   {FeaturePrivPolicies, LevelManager},
	"POST /api/privilege-policies":          {FeaturePrivPolicies, LevelAdmin},
	"PUT /api/privilege-policies/:id":       {FeaturePrivPolicies, LevelAdmin},
	"DELETE /api/privilege-policies/:id":    {FeaturePrivPolicies, LevelAdmin},

	"GET /api/remote-access-policies":        {FeatureAccessPolicy, LevelViewer},
	"GET /api/remote-access-policies/:id":    {FeatureAccessPolicy, LevelViewer},
	"PUT /api/remote-access-policies/:id":    {FeatureAccessPolicy, LevelManager},
	"POST /api/remote-access-policies":       {FeatureAccessPolicy, LevelAdmin},
	"DELETE /api/remote-access-policies/:id": {FeatureAccessPolicy, LevelAdmin},

	// ── Access requests ───────────────────────────────────────────────────
	"GET /api/access-requests/my": {FeatureMyRequests, LevelViewer},
	"POST /api/access-requests":   {FeatureMyRequests, LevelManager},

	// The Approver role is exactly these four at manager.
	"GET /api/access-requests":                     {FeatureApproveRequests, LevelViewer},
	"GET /api/machines/:id/access-requests":        {FeatureApproveRequests, LevelViewer},
	"GET /api/machines/:id/pending-requests-count": {FeatureApproveRequests, LevelViewer},
	"POST /api/access-requests/:id/approve":        {FeatureApproveRequests, LevelManager},
	"POST /api/access-requests/:id/reject":         {FeatureApproveRequests, LevelManager},
	"POST /api/access-requests/:id/revoke":         {FeatureApproveRequests, LevelManager},

	// ── Organisation ──────────────────────────────────────────────────────
	"GET /api/users":        {FeatureUsers, LevelViewer},
	"GET /api/users/:id":    {FeatureUsers, LevelViewer},
	"PUT /api/users/:id":    {FeatureUsers, LevelManager},
	"POST /api/users":       {FeatureUsers, LevelAdmin},
	"DELETE /api/users/:id": {FeatureUsers, LevelAdmin},

	"GET /api/groups":                             {FeatureGroups, LevelViewer},
	"GET /api/groups/:id":                         {FeatureGroups, LevelViewer},
	"GET /api/groups/:id/members":                 {FeatureGroups, LevelViewer},
	"GET /api/groups/:id/machines":                {FeatureGroups, LevelViewer},
	"GET /api/groups/:id/admins":                  {FeatureGroups, LevelViewer},
	"POST /api/groups/:id/members":                {FeatureGroups, LevelManager},
	"DELETE /api/groups/:id/members":              {FeatureGroups, LevelManager},
	"POST /api/groups/:id/machines":               {FeatureGroups, LevelManager},
	"DELETE /api/groups/:id/machines/:machine_id": {FeatureGroups, LevelManager},
	"POST /api/groups/:id/admins":                 {FeatureGroups, LevelManager},
	"DELETE /api/groups/:id/admins/:user_id":      {FeatureGroups, LevelManager},
	"POST /api/groups":                            {FeatureGroups, LevelAdmin},
	"PUT /api/groups/:id":                         {FeatureGroups, LevelAdmin},
	"DELETE /api/groups/:id":                      {FeatureGroups, LevelAdmin},

	// Reading which role somebody holds is part of seeing them.
	"GET /api/users/:id/roles": {FeatureUsers, LevelViewer},
	"GET /api/roles":           {FeatureRoles, LevelViewer},
	"GET /api/roles/portal":    {FeatureRoles, LevelViewer},
	"GET /api/roles/machine":   {FeatureRoles, LevelViewer},
	// Assigning an existing role is manager. Writing roles is admin, and is
	// how every other permission in this table gets granted.
	"POST /api/users/:id/roles": {FeatureRoles, LevelManager},
	"GET /api/roles/catalogue":  {FeatureRoles, LevelViewer},
	"POST /api/roles":           {FeatureRoles, LevelAdmin},
	"PUT /api/roles/:id":        {FeatureRoles, LevelAdmin},
	"DELETE /api/roles/:id":     {FeatureRoles, LevelAdmin},

	"GET /api/admin/organizations":            {FeatureOrganizations, LevelViewer},
	"GET /api/admin/organizations/:id":        {FeatureOrganizations, LevelViewer},
	"GET /api/admin/organizations/:id/stats":  {FeatureOrganizations, LevelViewer},
	"GET /api/admin/organizations/:id/users":  {FeatureOrganizations, LevelViewer},
	"GET /api/admin/organizations/:id/groups": {FeatureOrganizations, LevelViewer},
	"PUT /api/admin/organizations/:id":        {FeatureOrganizations, LevelManager},
	"POST /api/admin/organizations":           {FeatureOrganizations, LevelAdmin},
	"DELETE /api/admin/organizations/:id":     {FeatureOrganizations, LevelAdmin},

	"GET /api/entra-sync":       {FeatureDirectory, LevelViewer},
	"POST /api/entra-sync/run":  {FeatureDirectory, LevelManager},
	"POST /api/entra-sync/test": {FeatureDirectory, LevelManager},
	"POST /api/entra-sync":      {FeatureDirectory, LevelAdmin},

	// ── Operations ────────────────────────────────────────────────────────
	"GET /api/audit-events":       {FeatureAudit, LevelViewer},
	"GET /api/audit-logs":         {FeatureAudit, LevelViewer},
	"GET /api/audit-logs/tenants": {FeatureAudit, LevelViewer},
	// An export copies the trail somewhere this product cannot see again.
	"GET /api/audit-events/export": {FeatureAudit, LevelManager},
	"GET /api/compliance-report":   {FeatureAudit, LevelManager},

	"GET /api/logs/endpoint":                        {FeatureLogArchive, LevelViewer},
	"GET /api/log-management/config":                {FeatureLogArchive, LevelViewer},
	"GET /api/log-management/runs":                  {FeatureLogArchive, LevelViewer},
	"POST /api/log-management/archive-now":          {FeatureLogArchive, LevelManager},
	"POST /api/log-management/test-connection":      {FeatureLogArchive, LevelManager},
	"POST /api/log-management/runs/:run_id/restore": {FeatureLogArchive, LevelManager},
	"POST /api/log-management/config":               {FeatureLogArchive, LevelAdmin},
	"GET /api/config/s3":                            {FeatureLogArchive, LevelViewer},
	"POST /api/config/s3/test":                      {FeatureLogArchive, LevelManager},
	"POST /api/config/s3":                           {FeatureLogArchive, LevelAdmin},
	"GET /api/config/log-shipping":                  {FeatureLogArchive, LevelViewer},
	"POST /api/config/log-shipping":                 {FeatureLogArchive, LevelAdmin},

	"GET /api/deployments":                      {FeatureDeployments, LevelViewer},
	"GET /api/deployments/:id":                  {FeatureDeployments, LevelViewer},
	"GET /api/deployments/check/:subdomain":     {FeatureDeployments, LevelViewer},
	"PUT /api/deployments/:id/start":            {FeatureDeployments, LevelManager},
	"PUT /api/deployments/:id/stop":             {FeatureDeployments, LevelManager},
	"POST /api/deployments":                     {FeatureDeployments, LevelAdmin},
	"DELETE /api/deployments/:id":               {FeatureDeployments, LevelAdmin},
	"POST /api/deployments/:id/custom-domain":   {FeatureDeployments, LevelAdmin},
	"DELETE /api/deployments/:id/custom-domain": {FeatureDeployments, LevelAdmin},

	"GET /api/community/issues":                           {FeatureCommunity, LevelViewer},
	"GET /api/community/issues/:id":                       {FeatureCommunity, LevelViewer},
	"GET /api/community/issues/:id/fixes":                 {FeatureCommunity, LevelViewer},
	"POST /api/community/issues":                          {FeatureCommunity, LevelManager},
	"PUT /api/community/issues/:id":                       {FeatureCommunity, LevelManager},
	"POST /api/community/issues/:id/fixes":                {FeatureCommunity, LevelManager},
	"POST /api/community/issues/:id/fixes/:fix_id/like":   {FeatureCommunity, LevelManager},
	"DELETE /api/community/issues/:id/fixes/:fix_id/like": {FeatureCommunity, LevelManager},
	"POST /api/community/issues/:id/fixes/:fix_id/accept": {FeatureCommunity, LevelManager},
	"POST /api/community/upload":                          {FeatureCommunity, LevelManager},
	"DELETE /api/community/issues/:id":                    {FeatureCommunity, LevelAdmin},

	"GET /api/fleet-config":                     {FeatureFleetConfig, LevelViewer},
	"POST /api/fleet-config/upgrade-agents":     {FeatureFleetConfig, LevelManager},
	"POST /api/fleet-config/apply-default-user": {FeatureFleetConfig, LevelManager},
	"PUT /api/fleet-config":                     {FeatureFleetConfig, LevelAdmin},

	// ── Settings ──────────────────────────────────────────────────────────
	"PUT /api/admin/branding":      {FeatureBranding, LevelAdmin},
	"GET /api/admin/mfa-settings":  {FeatureMFA, LevelViewer},
	"PUT /api/admin/mfa-settings":  {FeatureMFA, LevelAdmin},
	"GET /api/admin/oidc-settings": {FeatureOIDC, LevelViewer},
	"PUT /api/admin/oidc-settings": {FeatureOIDC, LevelAdmin},
}

// RouteKey is how a route is named in the tables above.
func RouteKey(method, route string) string {
	return method + " " + route
}

// NeedsFor returns what a route requires, and whether it is classified at all.
func NeedsFor(method, route string) (feature string, level Level, classified bool) {
	if publicRoutes[RouteKey(method, route)] {
		return "", LevelNone, true
	}
	n, ok := routeNeeds[RouteKey(method, route)]
	if !ok {
		return "", LevelNone, false
	}
	return n.feature, n.level, true
}

// IsPublicRoute reports whether a route needs no permission at all.
func IsPublicRoute(method, route string) bool {
	return publicRoutes[RouteKey(method, route)]
}

// safeMethod reports whether a method cannot, by itself, change anything.
//
// Used only for the message on a refusal, never for the decision: this
// product has three GETs that open a shell or a desktop, so a decision made
// on the method alone would hand out exactly the wrong thing.
func safeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// ClassifiedRoutes lists every route either table names.
//
// For the audit test, which checks the tables against the real router in both
// directions: a route with no entry is refused to everybody, and an entry
// with no route is either a dead line or — worse — a path typed slightly
// wrong, in which case the real route is the one being refused.
func ClassifiedRoutes() []string {
	out := make([]string, 0, len(routeNeeds)+len(publicRoutes))
	for key := range routeNeeds {
		out = append(out, key)
	}
	for key := range publicRoutes {
		out = append(out, key)
	}
	return out
}
