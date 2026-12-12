package database

// RoleFromDirectoryNames picks the portal role for an account a directory
// just told us about.
//
// One rule, one place. There are two directories feeding this product —
// Keycloak realm roles through the reconciler, and Entra through
// entrasync — and before this they each decided separately. Both defaulted
// to "user", and neither had a viewer branch at all, so a viewer read back
// from a directory quietly became somebody who could act.
//
// # Why the default is viewer
//
// A directory holds everybody an organisation employs, including the people
// who will never open this product. Whatever they land as is what the estate
// is exposed to until somebody reviews a list they did not ask for. Arriving
// able to see and not to act makes that review something an administrator
// does when they get to it, rather than something that has to happen before
// the next sync runs.
//
// # Why an unrecognised name is not an error
//
// A realm carries roles that have nothing to do with this product. They are
// ignored rather than refused: the question being asked is "what is the most
// this directory says about them", and the answer to "nothing I recognise"
// is the safe floor, not a failure.
func RoleFromDirectoryNames(names []string) string {
	best := RoleViewer
	for _, name := range names {
		switch name {
		case RoleSuperAdmin:
			// Nothing outranks it, so there is no reason to keep looking.
			return RoleSuperAdmin
		case RoleCompanyAdmin:
			best = RoleCompanyAdmin
		case RoleUser:
			if best != RoleCompanyAdmin {
				best = RoleUser
			}
		}
	}
	return best
}
