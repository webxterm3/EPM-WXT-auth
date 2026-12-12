package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/vsay/vsay-auth/internal/middleware"
)

// ── The lockout invariant ─────────────────────────────────────────────────

// Built-in roles are editable and a role may grant anything. Together those
// mean a super administrator can edit the role that lets them edit roles and
// leave the organisation permanently unable to change any permission through
// any screen. These two permissions are what stops that.
func TestTheSuperAdministratorKeepsControlOfRolesAndUsers(t *testing.T) {
	perms := map[string]string{
		middleware.FeatureRoles:    "viewer", // somebody lowered it
		middleware.FeatureUsers:    "none",
		middleware.FeatureMachines: "admin",
	}

	forced := applyLockedFeatures(middleware.RoleIDSuperAdmin, perms)

	if perms[middleware.FeatureRoles] != "admin" {
		t.Errorf("Roles saved as %q — nobody could ever change a role again",
			perms[middleware.FeatureRoles])
	}
	if perms[middleware.FeatureUsers] != "admin" {
		t.Errorf("Users saved as %q", perms[middleware.FeatureUsers])
	}
	if len(forced) != 2 {
		t.Errorf("forced %v, want both locked features reported back so the person "+
			"is told what was overridden", forced)
	}
	// Everything else is still theirs to set.
	if perms[middleware.FeatureMachines] != "admin" {
		t.Error("a feature that is not locked was changed")
	}
}

// Only the Super Administrator role is pinned. An organisation that wants an
// Administrator who cannot touch roles must be able to have one.
func TestOtherRolesAreNotPinned(t *testing.T) {
	for _, roleID := range []string{middleware.RoleIDAdmin, middleware.RoleIDUser, "approver"} {
		perms := map[string]string{middleware.FeatureRoles: "viewer"}
		if forced := applyLockedFeatures(roleID, perms); forced != nil {
			t.Errorf("%s had %v forced on it", roleID, forced)
		}
		if perms[middleware.FeatureRoles] != "viewer" {
			t.Errorf("%s had its Roles level changed", roleID)
		}
	}
}

// Editing your own role down is the ordinary way to lock yourself out by
// accident, and the forced features above do not catch it: an administrator
// editing the Administrator role is not editing Super Administrator.
func TestYouCannotRemoveYourOwnControlOfRoles(t *testing.T) {
	err := checkNotLockingSelfOut("company_admin", "company_admin",
		map[string]string{middleware.FeatureRoles: "manager"})

	if err == nil {
		t.Fatal("an administrator was allowed to remove their own control of roles")
	}
	if !errors.Is(err, ErrWouldLockOut) {
		t.Errorf("error does not identify as a lockout: %v", err)
	}
	// The message has to say what to do, or the person is stuck with a
	// refusal and no next step.
	if !strings.Contains(err.Error(), "Roles back to admin") {
		t.Errorf("message does not say how to proceed: %v", err)
	}
}

func TestYouMayEditSomebodyElsesRoleDown(t *testing.T) {
	if err := checkNotLockingSelfOut("super_admin", "company_admin",
		map[string]string{middleware.FeatureRoles: "none"}); err != nil {
		t.Errorf("editing a role you do not hold was refused: %v", err)
	}
}

func TestKeepingYourOwnControlIsAllowed(t *testing.T) {
	if err := checkNotLockingSelfOut("company_admin", "company_admin",
		map[string]string{middleware.FeatureRoles: "admin"}); err != nil {
		t.Errorf("a change that keeps role control was refused: %v", err)
	}
}

// ── Validation ────────────────────────────────────────────────────────────

// Refused on the way in, not dropped.
//
// Dropping is right when reading an old row back — the product has to keep
// working — but on the way in it would mean an administrator saves a role, is
// told it worked, and finds a permission they set is simply not there.
func TestAnUnknownFeatureIsRefusedNotIgnored(t *testing.T) {
	_, err := validateRole(RoleInput{
		ID: "approver", Name: "Approver",
		Permissions: map[string]string{"machines.ssh": "admin"},
	}, false)

	if err == nil {
		t.Fatal("a role naming a feature that does not exist was accepted")
	}
	if !strings.Contains(err.Error(), "machines.ssh") {
		t.Errorf("the message does not name the feature: %v", err)
	}
}

func TestAnUnknownLevelIsRefused(t *testing.T) {
	_, err := validateRole(RoleInput{
		ID: "approver", Name: "Approver",
		Permissions: map[string]string{middleware.FeatureMachines: "administrator"},
	}, false)
	if err == nil {
		t.Fatal("a role with a level that does not exist was accepted")
	}
}

// A level of none is simply absent. Storing it would make every role carry an
// entry for all thirty-one features.
func TestNoneIsLeftOutRatherThanStored(t *testing.T) {
	perms, err := validateRole(RoleInput{
		ID: "approver", Name: "Approver",
		Permissions: map[string]string{
			middleware.FeatureMachines: "viewer",
			middleware.FeatureUsers:    "none",
			middleware.FeatureGroups:   "",
		},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(perms) != 1 {
		t.Errorf("stored %v, want only the one real level", perms)
	}
}

// A custom role may not take a built-in id: the id is what every user's Role
// field stores, so a clash would silently repoint everybody who holds the
// built-in.
func TestACustomRoleCannotTakeABuiltInId(t *testing.T) {
	for _, id := range []string{"super_admin", "company_admin", "user", "viewer"} {
		if _, err := validateRole(RoleInput{
			ID: id, Name: "Mine", Permissions: map[string]string{},
		}, false); err == nil {
			t.Errorf("a custom role was allowed to take the built-in id %q", id)
		}
	}
}

func TestARoleIdHasToBeUsable(t *testing.T) {
	for _, id := range []string{
		"", "a", "ab", "Approver", "approver!", "approver space",
		"1approver", "approver-", "-approver",
		strings.Repeat("a", 41),
	} {
		if _, err := validateRole(RoleInput{
			ID: id, Name: "Approver", Permissions: map[string]string{},
		}, false); err == nil {
			t.Errorf("the id %q was accepted", id)
		}
	}
	for _, id := range []string{"approver", "help-desk", "tier_2_support", "abc"} {
		if _, err := validateRole(RoleInput{
			ID: id, Name: "Approver", Permissions: map[string]string{},
		}, false); err != nil {
			t.Errorf("the id %q was refused: %v", id, err)
		}
	}
}

func TestARoleNeedsAName(t *testing.T) {
	if _, err := validateRole(RoleInput{
		ID: "approver", Name: "   ", Permissions: map[string]string{},
	}, false); err == nil {
		t.Error("a role with no name was accepted; it is what an administrator picks from")
	}
}

// A built-in role is edited by id, not created, so its id is not validated
// against the custom-role pattern — "super_admin" would fail it.
func TestABuiltInRoleIsNotHeldToTheCustomIdRules(t *testing.T) {
	if _, err := validateRole(RoleInput{
		Name: "Super Administrator", Permissions: map[string]string{},
	}, true); err != nil {
		t.Errorf("editing a built-in role was refused: %v", err)
	}
}

// ── No escalation through delegation ──────────────────────────────────────

// An administrator may map people to roles, but not to a role stronger than
// their own.
//
// The product used to say this as "a company admin cannot assign
// super_admin", which was the rule written for exactly one role. Custom roles
// are why that stopped being enough: a role granting everything is a super
// administrator under another name, and assigning it would promote somebody
// above the person doing the assigning.
func TestAnAdministratorCannotHandOutMoreThanTheyHold(t *testing.T) {
	admin, _ := middleware.BuiltIn(middleware.RoleIDAdmin)
	superAdmin, _ := middleware.BuiltIn(middleware.RoleIDSuperAdmin)

	err := checkNoEscalation(admin.Permissions, superAdmin.Permissions)
	if err == nil {
		t.Fatal("an administrator was allowed to assign a role stronger than their own")
	}
	// The message has to say what to do next, or the person is stuck.
	if !strings.Contains(err.Error(), "super administrator") {
		t.Errorf("the message does not say who can do it: %v", err)
	}
}

// The same holds for a custom role that quietly grants everything — which is
// the case the named check could never have caught.
func TestACustomRoleCannotBeUsedToPromotePastYourself(t *testing.T) {
	admin, _ := middleware.BuiltIn(middleware.RoleIDAdmin)

	godMode := middleware.Permissions{}
	for _, f := range middleware.Features {
		godMode[f.Key] = middleware.LevelAdmin
	}

	if err := checkNoEscalation(admin.Permissions, godMode); err == nil {
		t.Error("an administrator could assign a custom role granting everything")
	}
}

// A super administrator holds everything, so the rule never refuses them and
// needs no exception written for it.
func TestASuperAdministratorIsNeverRefusedByTheEscalationRule(t *testing.T) {
	superAdmin, _ := middleware.BuiltIn(middleware.RoleIDSuperAdmin)

	for _, b := range middleware.BuiltInRoles {
		if err := checkNoEscalation(superAdmin.Permissions, b.Permissions); err != nil {
			t.Errorf("a super administrator was refused assigning %q: %v", b.ID, err)
		}
	}
}

// Assigning a weaker or equal role is ordinary and must not be refused —
// otherwise an administrator cannot do the job the rule is meant to leave
// them.
func TestAssigningAWeakerRoleIsAllowed(t *testing.T) {
	admin, _ := middleware.BuiltIn(middleware.RoleIDAdmin)
	user, _ := middleware.BuiltIn(middleware.RoleIDUser)
	viewer, _ := middleware.BuiltIn(middleware.RoleIDViewer)

	for name, perms := range map[string]middleware.Permissions{
		"user":   user.Permissions,
		"viewer": viewer.Permissions,
		"admin":  admin.Permissions,
	} {
		if err := checkNoEscalation(admin.Permissions, perms); err != nil {
			t.Errorf("an administrator was refused assigning %s: %v", name, err)
		}
	}
}
