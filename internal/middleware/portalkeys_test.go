package middleware

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The portal writes the feature keys out in TypeScript so a typo is a compile
// error there rather than a permission that silently never matches. That only
// works while the two lists agree.
//
// The drift is silent and the direction matters: a key renamed here and not
// there shows up as "this tab is hidden from everybody", which somebody
// notices. A key renamed there and not here shows up as `can()` returning
// false for a permission people hold — same thing, noticed. Neither opens
// anything up, which is why this is a test rather than a shared generated
// file; but both waste an afternoon, which is why it is a test at all.
func TestThePortalKnowsTheSameFeatureKeys(t *testing.T) {
	const portalFile = "../../../vsay-terminal-next/lib/permissions.ts"

	src, err := os.ReadFile(portalFile)
	if err != nil {
		// The portal is a separate repository and may not be checked out.
		// Skipped rather than failed, and SAID, because a check that
		// disappears without a word is how the existing coverage test came to
		// be passing on nothing.
		t.Skipf("portal not checked out alongside (%s); feature-key drift is unchecked "+
			"in this run", portalFile)
	}

	portal := map[string]bool{}
	for _, m := range regexp.MustCompile(`'([a-z]+(?:\.[a-z]+)?)'`).FindAllStringSubmatch(string(src), -1) {
		portal[m[1]] = true
	}

	var missing []string
	for _, f := range Features {
		if !portal[f.Key] {
			missing = append(missing, f.Key)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d feature(s) are in the catalogue but not in the portal's F object "+
			"(%s), so nothing in the interface can gate on them:\n  %s",
			len(missing), portalFile, strings.Join(missing, "\n  "))
	}
}
