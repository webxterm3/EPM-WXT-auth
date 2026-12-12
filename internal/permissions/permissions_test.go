package permissions

import (
	"testing"

	"github.com/vsay/vsay-auth/internal/middleware"
)

// A stored role turns into the ordered levels the guard compares.
func TestStoredLevelsAreDecoded(t *testing.T) {
	got := decodePermissions(map[string]string{
		middleware.FeatureMachines:        "viewer",
		middleware.FeatureApproveRequests: "manager",
		middleware.FeatureAppPolicies:     "admin",
	})

	if got.Level(middleware.FeatureMachines) != middleware.LevelViewer {
		t.Error("viewer did not decode")
	}
	if got.Level(middleware.FeatureApproveRequests) != middleware.LevelManager {
		t.Error("manager did not decode")
	}
	if got.Level(middleware.FeatureAppPolicies) != middleware.LevelAdmin {
		t.Error("admin did not decode")
	}
}

// A level this build does not understand grants nothing.
//
// Levels are stored as words rather than numbers precisely so that
// renumbering them in code cannot silently change what every stored role
// grants — but that only helps if an unreadable word is refused rather than
// guessed at.
func TestAnUnreadableLevelGrantsNothing(t *testing.T) {
	got := decodePermissions(map[string]string{
		middleware.FeatureMachines: "administrator", // not a level
		middleware.FeatureUsers:    "",
		middleware.FeatureGroups:   "Admin", // ours, wrong case
	})

	for _, f := range []string{middleware.FeatureMachines, middleware.FeatureUsers, middleware.FeatureGroups} {
		if got.Level(f) != middleware.LevelNone {
			t.Errorf("%s decoded to %v from an unreadable level", f, got.Level(f))
		}
	}
}

// A feature renamed in code leaves rows behind carrying the old key. A stale
// key must not keep granting what it used to under a name nothing checks.
func TestAStaleFeatureKeyIsDropped(t *testing.T) {
	got := decodePermissions(map[string]string{
		middleware.FeatureMachines: "admin",
		"machines.ssh":             "admin",
	})

	if _, ok := got["machines.ssh"]; ok {
		t.Error("a key this build does not know survived")
	}
	if got.Level(middleware.FeatureMachines) != middleware.LevelAdmin {
		t.Error("a key that is still real was dropped")
	}
}

// What is written is what comes back.
func TestEncodeAndDecodeRoundTrip(t *testing.T) {
	original := middleware.Permissions{
		middleware.FeatureMachines:        middleware.LevelViewer,
		middleware.FeatureApproveRequests: middleware.LevelManager,
		middleware.FeatureRoles:           middleware.LevelAdmin,
	}

	back := decodePermissions(EncodePermissions(original))

	for feature, want := range original {
		if back.Level(feature) != want {
			t.Errorf("%s came back as %v, want %v", feature, back.Level(feature), want)
		}
	}
}

// "none" is never written. Storing it would mean every role carries an entry
// for all thirty-one features, and a feature added later would arrive as an
// explicit "none: false" rather than simply being absent.
func TestNoneIsNotStored(t *testing.T) {
	encoded := EncodePermissions(middleware.Permissions{
		middleware.FeatureMachines: middleware.LevelViewer,
		middleware.FeatureUsers:    middleware.LevelNone,
	})

	if _, ok := encoded[middleware.FeatureUsers]; ok {
		t.Error("a level of none was written")
	}
	if len(encoded) != 1 {
		t.Errorf("wrote %d entries, want 1: %v", len(encoded), encoded)
	}
}
