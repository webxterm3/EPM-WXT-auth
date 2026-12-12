package database

import (
	"os"
	"strings"
	"testing"
)

// An account a directory provisions arrives able to see and not to act.
//
// Both directories feeding this product used to default to "user", and
// neither had a viewer branch: a viewer in the directory became somebody who
// could act, and nothing said so. A directory holds everybody an organisation
// employs — including the people who will never open this product — so the
// floor is what the estate is exposed to until somebody reviews a list they
// did not ask for.
func TestAnUnrecognisedDirectoryRoleBecomesAViewer(t *testing.T) {
	for _, names := range [][]string{
		nil,
		{},
		{""},
		{"offline_access", "uma_authorization"}, // every Keycloak realm has these
		{"Administrator"},                       // a plausible name that is not ours
		{"USER"},                                // ours, wrong case
	} {
		if got := RoleFromDirectoryNames(names); got != RoleViewer {
			t.Errorf("RoleFromDirectoryNames(%v) = %q, want %q", names, got, RoleViewer)
		}
	}
}

// A role the directory really does carry is honoured, so the floor is a
// default and not a ceiling.
func TestARecognisedDirectoryRoleIsUsed(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{RoleViewer}, RoleViewer},
		{[]string{RoleUser}, RoleUser},
		{[]string{RoleCompanyAdmin}, RoleCompanyAdmin},
		{[]string{RoleSuperAdmin}, RoleSuperAdmin},
	} {
		if got := RoleFromDirectoryNames(tc.names); got != tc.want {
			t.Errorf("RoleFromDirectoryNames(%v) = %q, want %q", tc.names, got, tc.want)
		}
	}
}

// A realm carries many roles at once, and the answer is the most the
// directory says — not whichever happened to be listed first.
func TestTheHighestDirectoryRoleWins(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{RoleUser, RoleCompanyAdmin}, RoleCompanyAdmin},
		{[]string{RoleCompanyAdmin, RoleUser}, RoleCompanyAdmin},
		{[]string{RoleCompanyAdmin, RoleSuperAdmin}, RoleSuperAdmin},
		{[]string{RoleSuperAdmin, RoleUser}, RoleSuperAdmin},
		{[]string{RoleViewer, RoleUser}, RoleUser},
		{[]string{"offline_access", RoleCompanyAdmin, "uma_authorization"}, RoleCompanyAdmin},
	} {
		if got := RoleFromDirectoryNames(tc.names); got != tc.want {
			t.Errorf("RoleFromDirectoryNames(%v) = %q, want %q", tc.names, got, tc.want)
		}
	}
}

// The reconciler must never write the portal role onto a user who already
// exists.
//
// MongoDB owns that role: an administrator promotes somebody in the portal,
// and a directory running on a timer must not undo it in the background with
// nothing in any screen to show it happened. Checked against the source
// because the alternative is a Keycloak server and a Mongo instance, and the
// thing worth guarding is one assignment nobody should add.
func TestTheReconcilerNeverWritesTheRoleOfAnExistingUser(t *testing.T) {
	src, err := os.ReadFile("../services/reconciler.go")
	if err != nil {
		t.Fatalf("reading the reconciler: %v", err)
	}

	start := strings.Index(string(src), "func (r *Reconciler) updateUserFromKeycloak(")
	if start < 0 {
		t.Fatal("updateUserFromKeycloak not found — this test is checking nothing")
	}
	end := strings.Index(string(src)[start:], "\n}\n")
	if end < 0 {
		t.Fatal("could not find the end of updateUserFromKeycloak")
	}
	body := string(src)[start : start+end]

	for _, forbidden := range []string{"dbUser.Role", "dbUser.MachineRole"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("updateUserFromKeycloak assigns %s — a directory sync would "+
				"revert role changes made in the portal, on a timer, silently", forbidden)
		}
	}

	// UpdateUser is a whole-document $set, so calling it here would write the
	// role back even without an explicit assignment. That is the trap the
	// function's own comment warns about.
	if strings.Contains(body, "UpdateUser(") {
		t.Error("updateUserFromKeycloak calls store.UpdateUser, which is a whole-document " +
			"$set: it writes dbUser.Role back and silently reverts portal role changes")
	}
}
