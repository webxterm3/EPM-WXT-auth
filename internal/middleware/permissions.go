package middleware

import (
	"sort"
	"strings"
)

// Permissions is what a role grants: a level per feature.
//
// A feature that is absent is LevelNone. Storing the absence explicitly would
// mean every role carries thirty-one entries and a feature added later is
// silently "none: false" rather than simply missing — so absent is the
// default, and the default is nothing.
type Permissions map[string]Level

// Level returns how much of a feature this grants.
func (p Permissions) Level(feature string) Level {
	if p == nil {
		return LevelNone
	}
	return p[feature]
}

// Can reports whether this grants at least want on feature.
//
// The whole authorisation check is this comparison, which is the point of
// making the levels ordered: there is no table of which level implies which.
func (p Permissions) Can(feature string, want Level) bool {
	if want == LevelNone {
		return true
	}
	return p.Level(feature) >= want
}

// Clean drops anything this build does not recognise.
//
// Applied when a role is read back from the database. A feature renamed in
// code leaves rows behind that still carry the old key, and a stale key must
// not keep granting what it used to under a name nothing checks any more.
func (p Permissions) Clean() Permissions {
	out := make(Permissions, len(p))
	for key, level := range p {
		if level > LevelNone && KnownFeature(key) {
			out[key] = level
		}
	}
	return out
}

// everything is the permission set of somebody who may do anything.
func everything() Permissions {
	p := make(Permissions, len(Features))
	for _, f := range Features {
		p[f.Key] = LevelAdmin
	}
	return p
}

// atMost gives every feature the same level, then applies overrides.
func atMost(level Level, overrides Permissions) Permissions {
	p := make(Permissions, len(Features))
	for _, f := range Features {
		p[f.Key] = level
	}
	for key, l := range overrides {
		p[key] = l
	}
	return p
}

// BuiltInRole is one of the four roles that exist before anybody configures
// anything.
type BuiltInRole struct {
	ID          string
	Name        string
	Description string
	Permissions Permissions
}

// Built-in role ids are the role strings this product already stores on every
// user, so no migration is needed: an existing user's role string IS the id
// of their role.
const (
	RoleIDSuperAdmin = RoleSuperAdmin
	RoleIDAdmin      = RoleCompanyAdmin
	RoleIDUser       = RoleUser
	RoleIDViewer     = "viewer"
)

// BuiltInRoles are the four defaults.
//
// They are defined in code, not seeded into the database, so that a fresh
// installation and an installation whose roles collection was lost behave the
// same. An administrator editing one stores an override row; deleting that
// row restores what is written here, which is the only way back from an edit
// that went wrong.
//
// Their permissions are chosen to reproduce EXACTLY what the four role
// strings do today. That is deliberate: this change is meant to be invisible
// when it lands, so the model can be proved against the running product
// before anything is exposed.
var BuiltInRoles = []BuiltInRole{
	{
		ID:          RoleIDSuperAdmin,
		Name:        "Super Administrator",
		Description: "Everything, everywhere, including the roles themselves.",
		Permissions: everything(),
	},
	{
		ID:   RoleIDAdmin,
		Name: "Administrator",
		Description: "Runs the organisation: machines, policies, people and groups. " +
			"Cannot change the licence, the branding, sign-on or the other " +
			"installation-wide settings.",
		Permissions: atMost(LevelAdmin, Permissions{
			// Installation-wide rather than organisation-wide. An
			// administrator reads these and does not set them.
			FeatureOrganizations: LevelViewer,
			FeatureBranding:      LevelViewer,
			FeatureMFA:           LevelViewer,
			FeatureOIDC:          LevelViewer,
			FeatureLicense:       LevelNone,
			FeatureMetrics:       LevelNone,
			// Assigning roles, yes. Writing them, no: creating a role is the
			// power to grant any power, so it stays with a super
			// administrator.
			FeatureRoles: LevelManager,
		}),
	},
	{
		ID:   RoleIDUser,
		Name: "User",
		Description: "Uses the machines they have been given access to, and asks " +
			"for access to others.",
		Permissions: Permissions{
			FeatureMachines:      LevelViewer,
			FeatureMachineShell:  LevelManager,
			FeatureMachineRemote: LevelManager,
			FeatureMachineCmd:    LevelManager,
			FeatureAccounts:      LevelViewer,
			FeatureApplications:  LevelViewer,
			FeatureMachineLogs:   LevelViewer,
			FeatureSessions:      LevelManager,
			// Both of these match what a user can reach today, which the
			// gateway did not check at all. The machine page calls
			// update-check on load for everybody, and the Access Users tab
			// is open to anybody who can see the machine.
			//
			// They are over-permissive, and that is the point of writing them
			// down: an administrator can now build a role without them, which
			// was not expressible before. Changing the default is a decision
			// to take deliberately, not as a side effect of this change.
			FeatureMachineAccess: LevelManager,
			FeatureAgentUpdate:   LevelManager,
			FeatureMyRequests:    LevelManager,
			FeaturePackages:      LevelViewer,
			FeatureCommunity:     LevelManager,
		},
	},
	{
		ID:   RoleIDViewer,
		Name: "Viewer",
		Description: "Sees what a user sees and changes nothing. Cannot open a " +
			"terminal or a remote session.",
		Permissions: Permissions{
			FeatureMachines:     LevelViewer,
			FeatureAccounts:     LevelViewer,
			FeatureApplications: LevelViewer,
			FeatureMachineLogs:  LevelViewer,
			FeatureSessions:     LevelViewer,
			FeaturePackages:     LevelViewer,
			FeatureCommunity:    LevelViewer,
		},
	},
}

// builtInByID indexes them once.
var builtInByID = func() map[string]BuiltInRole {
	m := make(map[string]BuiltInRole, len(BuiltInRoles))
	for _, r := range BuiltInRoles {
		m[r.ID] = r
	}
	return m
}()

// BuiltIn returns a built-in role by id.
func BuiltIn(id string) (BuiltInRole, bool) {
	r, ok := builtInByID[id]
	return r, ok
}

// LockedFeatures may not be lowered on the Super Administrator role.
//
// Built-in roles are editable, which means a super administrator can edit the
// role that lets them edit roles — and leave the organisation permanently
// unable to administer its own product, with no way back through any screen.
//
// The same shape as the invariant this product already enforces on endpoints:
// never leave a machine with no administrator who can actually sign in. Here:
// never leave an organisation with nobody who can grant anything.
var LockedFeatures = []string{FeatureRoles, FeatureUsers}

// IsLocked reports whether a feature is pinned to admin on the Super
// Administrator role.
func IsLocked(feature string) bool {
	for _, f := range LockedFeatures {
		if f == feature {
			return true
		}
	}
	return false
}

// EncodeHeader renders a permission set for the X-User-Permissions header.
//
// "feature:level,feature:level", sorted so the same set always produces the
// same string — which makes a proxy log diffable and a test readable. Levels
// of none are left out: a feature that is absent is one the holder does not
// have, the same rule the stored roles follow.
func EncodeHeader(p Permissions) string {
	keys := make([]string, 0, len(p))
	for key, level := range p {
		if level > LevelNone {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	var b strings.Builder
	for i, key := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(key)
		b.WriteByte(':')
		b.WriteString(p[key].String())
	}
	return b.String()
}
