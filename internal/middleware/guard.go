package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// PermissionsFor resolves what a role grants. Supplied at start-up so the
// guard does not depend on the database package.
//
// It is called on EVERY authenticated request, so the implementation is
// expected to cache. It is resolved per request rather than read from the
// token on purpose: the role is signed into a JWT that lives for a day, and a
// permission system that cannot revoke within a day is not one. The API-key
// path already re-reads the user for exactly this reason.
type PermissionsFor func(tenantID, roleID string) Permissions

// resolver is set once at start-up. Nil means "built-in roles only", which is
// what a fresh installation has and what every test gets by default.
var resolver PermissionsFor

// SetPermissionResolver installs the lookup. Called once from main.
func SetPermissionResolver(f PermissionsFor) { resolver = f }

// Resolve returns the permission set for a role.
//
// Falls back to the built-in definition when nothing else answers, so the
// product works before any role has ever been stored — and keeps working if
// the roles collection is lost, which is the only way back from an edit that
// went wrong.
func Resolve(tenantID, roleID string) Permissions {
	if resolver != nil {
		if p := resolver(tenantID, roleID); p != nil {
			return p
		}
	}
	if b, ok := BuiltIn(roleID); ok {
		return b.Permissions
	}
	// A role this build has never heard of grants nothing. Not "user", not
	// "viewer": an unknown role is a role that was deleted, renamed, or typed
	// wrong, and none of those is a reason to hand out access.
	return Permissions{}
}

// GuardPermissions refuses a request the caller's role does not allow.
//
// Returns false when the request was refused, in which case the caller must
// not continue. Called from inside AuthMiddleware, immediately after the role
// is known, so there is no authenticated route in the product that can be
// reached without passing it.
//
// # Default deny
//
// A route that is in neither table is refused — to everybody, including an
// administrator. That is the whole point: a route added without anybody
// deciding what it is must not be open, and the coverage test fails the build
// naming it long before this can be reached in production.
func GuardPermissions(c *gin.Context, tenantID, roleID string, logger *zap.Logger) bool {
	// FullPath is the registered route. Empty means the request matched
	// nothing, and an unmatched request is refused rather than allowed.
	route := c.FullPath()
	method := c.Request.Method

	if route != "" && IsPublicRoute(method, route) {
		return true
	}

	feature, want, classified := NeedsFor(method, route)
	if !classified {
		logger.Error("Refusing an unclassified route",
			zap.String("method", method), zap.String("route", route),
			zap.String("role", roleID))
		c.JSON(http.StatusForbidden, gin.H{
			"error": "This endpoint has no permission assigned, so it is refused. " +
				"This is a configuration fault, not a decision about your account.",
		})
		c.Abort()
		return false
	}

	if Resolve(tenantID, roleID).Can(feature, want) {
		return true
	}

	username, _ := c.Get("username")
	name, _ := username.(string)
	logger.Info("Refused by role permissions",
		zap.String("username", name),
		zap.String("role", roleID),
		zap.String("method", method),
		zap.String("route", route),
		zap.String("feature", feature),
		zap.String("needs", want.String()))

	c.JSON(http.StatusForbidden, gin.H{
		"error":   refusalMessage(method, want),
		"feature": feature,
		"needs":   want.String(),
	})
	c.Abort()
	return false
}

// refusalMessage says what was missing in words somebody can act on.
//
// Naming the level matters: "you cannot do this" sends a person to an
// administrator with nothing to ask for, while "this needs manager on
// Approve requests" is a sentence the administrator can act on directly.
func refusalMessage(method string, want Level) string {
	feature := "this"
	switch {
	case want == LevelAdmin:
		return "Your role can use " + feature + " but not create or delete here. " +
			"An administrator can raise your role's level for this feature."
	case want == LevelManager && safeMethod(method):
		// A GET that is not a read: a terminal, a desktop, an export.
		return "Your role can see this but not use it. " +
			"An administrator can raise your role's level for this feature."
	case want == LevelManager:
		return "Your role can see this but not change it. " +
			"An administrator can raise your role's level for this feature."
	default:
		return "Your role does not include this. " +
			"An administrator can grant it."
	}
}
