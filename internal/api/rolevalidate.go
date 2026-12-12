package api

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/vsay/vsay-auth/internal/middleware"
)

// Validation and the invariants that keep an organisation able to administer
// itself.
//
// Built-in roles are editable and a role may grant anything — both deliberate
// choices. Together they mean a super administrator can edit the role that
// lets them edit roles, save, and leave the organisation permanently unable
// to change any permission through any screen.
//
// The same shape as the invariant this product already enforces on endpoints:
// never leave a machine with no administrator who can actually sign in. Here:
// never leave an organisation with nobody who can grant anything.

// ErrWouldLockOut is returned when a change would leave nobody able to
// administer roles.
var ErrWouldLockOut = errors.New("this change would leave nobody able to manage roles")

// roleIDPattern is what a custom role id may look like. Lower case, because
// the id is compared against the string stored on every user and a role that
// differs only in case from another would be two roles nobody can tell apart.
var roleIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,38}[a-z0-9]$`)

// RoleInput is what an administrator sends.
type RoleInput struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Permissions map[string]string `json:"permissions"`
}

// validateRole checks an incoming role and returns the permissions to store.
//
// Unknown feature keys and unreadable levels are REFUSED here rather than
// quietly dropped. Dropping is right when reading an old row back — the
// product has to keep working — but on the way in it would mean an
// administrator saves a role, is told it worked, and finds a permission they
// set is simply not there.
func validateRole(in RoleInput, builtIn bool) (map[string]string, error) {
	if !builtIn {
		id := strings.TrimSpace(in.ID)
		if !roleIDPattern.MatchString(id) {
			return nil, fmt.Errorf("the role id %q is not usable: use lower-case letters, "+
				"digits, hyphens and underscores, 3 to 40 characters", in.ID)
		}
		if _, clash := middleware.BuiltIn(id); clash {
			return nil, fmt.Errorf("%q is the id of a built-in role; choose another", id)
		}
	}

	if strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("a role needs a name: it is what an administrator picks from")
	}

	out := make(map[string]string, len(in.Permissions))
	for feature, level := range in.Permissions {
		if !middleware.KnownFeature(feature) {
			return nil, fmt.Errorf("there is no feature called %q", feature)
		}
		parsed := middleware.ParseLevel(level)
		if parsed == middleware.LevelNone {
			if level != "" && level != "none" {
				return nil, fmt.Errorf("%q is not a level; use viewer, manager or admin", level)
			}
			// A level of none is simply left out. Storing it would make every
			// role carry an entry for all thirty-one features.
			continue
		}
		out[feature] = parsed.String()
	}
	return out, nil
}

// applyLockedFeatures forces the permissions a role may not be without.
//
// Only on the Super Administrator role, and only the two features without
// which no role could ever be changed again. Forced rather than refused
// because the person saving is almost always not trying to lock anything out
// — they lowered one row in a grid of thirty-one — and a refusal would make
// them hunt for which one.
func applyLockedFeatures(roleID string, perms map[string]string) (forced []string) {
	if roleID != middleware.RoleIDSuperAdmin {
		return nil
	}
	for _, feature := range middleware.LockedFeatures {
		if perms[feature] != middleware.LevelAdmin.String() {
			perms[feature] = middleware.LevelAdmin.String()
			forced = append(forced, feature)
		}
	}
	return forced
}

// checkNotLockingSelfOut refuses a change that would take away the editor's
// own ability to manage roles.
//
// Checked against the role the editor HOLDS, not the one being edited: an
// administrator editing their own role is the ordinary way to do this by
// accident, and nothing else would stop them.
func checkNotLockingSelfOut(editorRoleID, editedRoleID string, perms map[string]string) error {
	if editorRoleID != editedRoleID {
		return nil
	}
	if middleware.ParseLevel(perms[middleware.FeatureRoles]) >= middleware.LevelAdmin {
		return nil
	}
	return fmt.Errorf("%w: you hold %q, and this change removes its control of roles. "+
		"Ask somebody else with that control to make it, or raise Roles back to admin",
		ErrWouldLockOut, editedRoleID)
}

// checkNoEscalation refuses handing somebody more than the assigner holds.
//
// The existing rule — "a company admin may not assign super_admin" — is a
// special case of this one, and custom roles are how it stops being enough:
// a role that grants everything is a super administrator under another name,
// and an administrator assigning it would have promoted somebody above
// themselves.
//
// This is the general form, so the rule does not have to be restated for
// every role somebody invents. A super administrator holds everything and is
// therefore never refused by it, which is why it needs no exception.
func checkNoEscalation(assigner, granted middleware.Permissions) error {
	var over []string
	for _, f := range middleware.Features {
		if granted.Level(f.Key) > assigner.Level(f.Key) {
			over = append(over, f.Name)
		}
	}
	if len(over) == 0 {
		return nil
	}

	shown := over
	if len(shown) > 3 {
		shown = shown[:3]
	}
	return fmt.Errorf("this role grants more than your own on %s%s. "+
		"You cannot give somebody access you do not have yourself — ask a super "+
		"administrator to make this assignment",
		strings.Join(shown, ", "),
		map[bool]string{true: " and more", false: ""}[len(over) > len(shown)])
}
