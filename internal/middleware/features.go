package middleware

// The permission model: what can be controlled, and how much.
//
// A role says, for each FEATURE, how much of it the holder gets. Four levels,
// ordered, each containing the one below:
//
//	none    — the feature is not there at all
//	viewer  — read it
//	manager — operate what already exists
//	admin   — also create and delete
//
// The split that earns its keep is manager/admin. "Approve everybody's
// requests and change nothing else" is a real job, and it is not expressible
// as read/write: approving is not reading, and it is not creating either.

// Level is how much of a feature a role gets. Ordered, so a comparison is the
// whole check: holding admin satisfies a requirement of viewer.
type Level int

const (
	LevelNone Level = iota
	LevelViewer
	LevelManager
	LevelAdmin
)

// String is what the API and the role builder show.
func (l Level) String() string {
	switch l {
	case LevelViewer:
		return "viewer"
	case LevelManager:
		return "manager"
	case LevelAdmin:
		return "admin"
	default:
		return "none"
	}
}

// ParseLevel reads a level back.
//
// Anything unrecognised is NONE, not an error and not a default of viewer: a
// stored role with a value this build does not know about must grant nothing,
// because the alternative is a typo granting access. Callers that need to
// tell "absent" from "misspelt" check membership before parsing.
func ParseLevel(s string) Level {
	switch s {
	case "viewer":
		return LevelViewer
	case "manager":
		return LevelManager
	case "admin":
		return LevelAdmin
	default:
		return LevelNone
	}
}

// Feature is one thing a role can be given a level of: one screen, or one tab
// of one screen.
type Feature struct {
	Key   string
	Name  string
	Group string

	// Manages says what MANAGER means here, in words.
	//
	// Required, and the reason is the role builder. "Manage" means something
	// different for a policy than for an access request, and somebody
	// choosing a level for thirty features is guessing without it. The
	// catalogue test refuses a feature that does not say.
	Manages string

	// PortalOnly marks a feature that governs a SCREEN and no endpoint.
	//
	// Three of them exist, and the audit test would otherwise flag each as a
	// switch that does nothing — which is the right thing for it to flag, so
	// the exception is declared here rather than hidden in the test:
	//
	//   license   the licence state is readable by everybody on purpose (the
	//             expiry banner needs it), so what this feature controls is
	//             who sees the page, not who can call the endpoint
	//   metrics   the Prometheus endpoint is unauthenticated infrastructure
	//   packages  the agent downloads are the same public files for everyone
	//
	// A feature marked this way still gates its page in the portal. It just
	// cannot be enforced at the gateway, and saying so here is the difference
	// between a documented limit and a permission that quietly does nothing.
	PortalOnly bool
}

// Feature keys. Referenced from the route table and from the portal, so they
// are constants rather than strings written twice.
const (
	FeatureMachines      = "machines.list"
	FeatureMachineShell  = "machines.terminal"
	FeatureMachineRemote = "machines.remote"
	FeatureMachineCmd    = "machines.commands"
	FeatureAccounts      = "machines.accounts"
	FeatureApplications  = "machines.applications"
	FeatureMachineLogs   = "machines.logs"
	FeatureSessions      = "machines.sessions"
	FeatureMachineAccess = "machines.access"
	FeatureAgentUpdate   = "machines.agent"

	FeatureAppPolicies  = "policies.applications"
	FeaturePrivPolicies = "policies.privileges"
	FeatureAccessPolicy = "policies.remoteaccess"

	FeatureMyRequests      = "requests.mine"
	FeatureApproveRequests = "requests.approve"

	FeatureUsers         = "org.users"
	FeatureGroups        = "org.groups"
	FeatureRoles         = "org.roles"
	FeatureOrganizations = "org.organizations"
	FeatureDirectory     = "org.directory"

	FeatureAudit       = "audit"
	FeatureLogArchive  = "logmanagement"
	FeaturePackages    = "packages"
	FeatureDeployments = "deployments"
	FeatureCommunity   = "community"
	FeatureFleetConfig = "fleet.config"
	FeatureBranding    = "settings.branding"
	FeatureMFA         = "settings.mfa"
	FeatureOIDC        = "settings.oidc"
	FeatureLicense     = "license"
	FeatureMetrics     = "metrics"
)

// Groups, in the order the role builder shows them.
const (
	groupMachines = "Machines"
	groupPolicies = "Policies"
	groupRequests = "Access requests"
	groupOrg      = "Organisation"
	groupOps      = "Operations"
	groupSettings = "Settings"
)

// Features is the catalogue. The order here is the order of the role builder.
var Features = []Feature{
	{
		Key: FeatureMachines, Name: "Machines", Group: groupMachines,
		Manages: "Rename a machine, change its description, move it between groups.",
	},
	{
		Key: FeatureMachineShell, Name: "Terminal", Group: groupMachines,
		Manages: "Open a shell on a machine. There is no level above this one: a shell is total.",
	},
	{
		Key: FeatureMachineRemote, Name: "Remote control", Group: groupMachines,
		Manages: "Join somebody's live desktop, or open a remote desktop session.",
	},
	{
		Key: FeatureMachineCmd, Name: "Run commands", Group: groupMachines,
		Manages: "Send a command to a machine and read what it returned.",
	},
	{
		Key: FeatureAccounts, Name: "Local accounts", Group: groupMachines,
		Manages: "Re-scan accounts, enable or disable one, grant or remove administrator rights.",
	},
	{
		Key: FeatureApplications, Name: "Applications", Group: groupMachines,
		Manages: "Ask a machine to re-scan the software installed on it.",
	},
	{
		Key: FeatureMachineLogs, Name: "Machine logs", Group: groupMachines,
		Manages: "Ask a machine to ship its logs now.",
	},
	{
		Key: FeatureSessions, Name: "Sessions and recordings", Group: groupMachines,
		Manages: "End a session that is in progress; play a recording back.",
	},
	{
		Key: FeatureMachineAccess, Name: "Who can reach a machine", Group: groupMachines,
		Manages: "Grant and revoke a person's access to a machine.",
	},
	{
		Key: FeatureAgentUpdate, Name: "Agent updates", Group: groupMachines,
		Manages: "Check for an agent update and start one on a machine.",
	},

	{
		Key: FeatureAppPolicies, Name: "Application policies", Group: groupPolicies,
		Manages: "Simulate a policy and turn enforcement on or off, but not write a new rule.",
	},
	{
		Key: FeaturePrivPolicies, Name: "Privilege policies", Group: groupPolicies,
		Manages: "Simulate a policy and turn enforcement on or off, but not write a new rule.",
	},
	{
		Key: FeatureAccessPolicy, Name: "Remote access policy", Group: groupPolicies,
		Manages: "Change an existing policy's windows and approvers, but not add or remove one.",
	},

	{
		Key: FeatureMyRequests, Name: "Raise a request", Group: groupRequests,
		Manages: "Ask for access for yourself. There is nothing to administer here.",
	},
	{
		Key: FeatureApproveRequests, Name: "Approve requests", Group: groupRequests,
		Manages: "Approve, reject and revoke other people's requests. This is the Approver role.",
	},

	{
		Key: FeatureUsers, Name: "Users", Group: groupOrg,
		Manages: "Enable or disable somebody and assign them a role, but not create or delete accounts.",
	},
	{
		Key: FeatureGroups, Name: "Groups", Group: groupOrg,
		Manages: "Add and remove members and machines, but not create or delete the group itself.",
	},
	{
		Key: FeatureRoles, Name: "Roles", Group: groupOrg,
		Manages: "Assign existing roles to people. Creating and editing roles is admin, and is how every other permission is granted.",
	},
	{
		Key: FeatureOrganizations, Name: "Organisations", Group: groupOrg,
		Manages: "Edit an organisation's details, but not add or remove one.",
	},
	{
		Key: FeatureDirectory, Name: "Directory sync", Group: groupOrg,
		Manages: "Run a sync and test the connection, but not change which directory is connected.",
	},

	{
		Key: FeatureAudit, Name: "Audit and reporting", Group: groupOps,
		Manages: "Export the audit trail and generate a compliance report.",
	},
	{
		Key: FeatureLogArchive, Name: "Log management", Group: groupOps,
		Manages: "Archive now and restore a run, but not change where logs are kept.",
	},
	{
		Key: FeaturePackages, Name: "Packages", Group: groupOps,
		Manages:    "Nothing beyond viewing: the agent downloads are the same files for everyone.",
		PortalOnly: true,
	},
	{
		Key: FeatureDeployments, Name: "Deployments", Group: groupOps,
		Manages: "Start and stop a deployment, but not create or delete one.",
	},
	{
		Key: FeatureCommunity, Name: "Community", Group: groupOps,
		Manages: "Edit and accept fixes on issues, but not delete them.",
	},
	{
		Key: FeatureFleetConfig, Name: "Fleet configuration", Group: groupOps,
		Manages: "Apply the default account and upgrade every agent at once.",
	},

	{
		Key: FeatureBranding, Name: "Branding and theme", Group: groupSettings,
		Manages: "Nothing beyond viewing: branding is a single setting, so changing it is admin.",
	},
	{
		Key: FeatureMFA, Name: "Multi-factor authentication", Group: groupSettings,
		Manages: "Nothing beyond viewing: changing the policy is admin.",
	},
	{
		Key: FeatureOIDC, Name: "Single sign-on", Group: groupSettings,
		Manages: "Nothing beyond viewing: changing a provider is admin.",
	},
	{
		Key: FeatureLicense, Name: "License", Group: groupSettings,
		Manages:    "Nothing beyond viewing: the licence is read-only in this product.",
		PortalOnly: true,
	},
	{
		Key: FeatureMetrics, Name: "Metrics", Group: groupSettings,
		Manages:    "Nothing beyond viewing.",
		PortalOnly: true,
	},
}

// featureByKey indexes the catalogue once.
var featureByKey = func() map[string]Feature {
	m := make(map[string]Feature, len(Features))
	for _, f := range Features {
		m[f.Key] = f
	}
	return m
}()

// KnownFeature reports whether a key is in the catalogue.
//
// Used when a stored role is read back: a key this build does not recognise
// is dropped rather than carried, so a renamed feature cannot keep granting
// what it used to under a name nothing checks any more.
func KnownFeature(key string) bool {
	_, ok := featureByKey[key]
	return ok
}
