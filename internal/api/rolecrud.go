package api

import (
	"errors"
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/vsay/vsay-auth/internal/database"
	"github.com/vsay/vsay-auth/internal/middleware"
)

// Role management: the catalogue, the roles, and who may change them.
//
// Writing a role is the power to grant any power, so it stays with a super
// administrator. Assigning an existing role is an ordinary administrative
// act and sits with an administrator — the split the whole feature turns on.

// RoleInvalidator drops a role from the permission cache so an edit takes
// effect on the very next request rather than within the cache's TTL.
//
// An interface rather than the service itself, so this package does not
// import it — and so a test can see that the invalidation happened, which is
// the part that silently does not.
type RoleInvalidator interface {
	Invalidate(tenantID, roleID string)
}

// FeatureView is one row of the role builder.
type FeatureView struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	Manages string `json:"manages"`
	// PortalOnly says this feature governs a screen and not an endpoint, so
	// an administrator is not left wondering why setting it changed nothing
	// they could measure.
	PortalOnly bool `json:"portal_only"`
}

// RoleView is a role as the portal sees it.
type RoleView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	BuiltIn     bool   `json:"built_in"`
	// Edited marks a built-in whose permissions have been changed from the
	// definition in code. It is what the "reset" action is offered against.
	Edited      bool              `json:"edited"`
	Permissions map[string]string `json:"permissions"`
	// Holders is how many people have this role. Shown beside every role and
	// checked before a delete.
	Holders int64 `json:"holders"`
	// Locked lists the features this role may not be without.
	Locked []string `json:"locked,omitempty"`
}

// ListRoles returns the catalogue and every role in the organisation.
//
// Built-ins are included whether or not anybody has edited them: a built-in
// nobody has touched has no row, and would otherwise be missing from the list
// it heads.
func (h *RolesHandler) ListRoles(c *gin.Context) {
	tenantID := c.GetString("tenant_id")

	stored, err := h.store.ListRoles(tenantID)
	if err != nil {
		h.logger.Error("Failed to list roles", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list roles"})
		return
	}
	byID := make(map[string]*database.Role, len(stored))
	for _, r := range stored {
		byID[r.ID] = r
	}

	var views []RoleView

	// The four built-ins first, in their defined order, so the list always
	// starts the same way.
	for _, b := range middleware.BuiltInRoles {
		view := RoleView{
			ID: b.ID, Name: b.Name, Description: b.Description,
			BuiltIn:     true,
			Permissions: encodeLevels(b.Permissions),
		}
		if row, edited := byID[b.ID]; edited {
			view.Edited = true
			view.Name = row.Name
			view.Description = row.Description
			view.Permissions = row.Permissions
		}
		if b.ID == middleware.RoleIDSuperAdmin {
			view.Locked = middleware.LockedFeatures
		}
		views = append(views, view)
	}

	for _, r := range stored {
		if _, isBuiltIn := middleware.BuiltIn(r.ID); isBuiltIn {
			continue // already folded in above
		}
		views = append(views, RoleView{
			ID: r.ID, Name: r.Name, Description: r.Description,
			Permissions: r.Permissions,
		})
	}

	// Holder counts, which is what makes a role list answerable: "can I
	// delete this" and "does anybody actually use it" are the two questions
	// asked of it.
	for i := range views {
		if n, err := h.store.CountUsersWithRole(tenantID, views[i].ID); err == nil {
			views[i].Holders = n
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"roles":    views,
		"features": featureViews(),
		"levels":   []string{"none", "viewer", "manager", "admin"},
	})
}

// SaveRole creates or updates a role. Super administrator only.
func (h *RolesHandler) SaveRole(c *gin.Context) {
	tenantID := c.GetString("tenant_id")
	editorRole := c.GetString("role")

	var in RoleInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// On an update the id comes from the path, which is the only one that
	// can be trusted: a body naming a different role would edit that one.
	if id := c.Param("id"); id != "" {
		in.ID = id
	}

	_, isBuiltIn := middleware.BuiltIn(in.ID)

	perms, err := validateRole(in, isBuiltIn)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	forced := applyLockedFeatures(in.ID, perms)

	if err := checkNotLockingSelfOut(editorRole, in.ID, perms); err != nil {
		// 409 rather than 403: the request is permitted, its RESULT is not.
		// A 403 would read as "you may not edit roles", which is the opposite
		// of true for the only person who sees this.
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}

	role := &database.Role{
		ID: in.ID, TenantID: tenantID,
		Name: in.Name, Description: in.Description,
		BuiltIn: isBuiltIn, Permissions: perms,
		UpdatedBy: c.GetString("username"),
	}
	if err := h.store.UpsertRole(role); err != nil {
		h.logger.Error("Failed to save role", zap.String("role", in.ID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save the role"})
		return
	}

	h.invalidate(tenantID, in.ID)

	h.logger.Info("Role saved",
		zap.String("role", in.ID), zap.String("tenant_id", tenantID),
		zap.String("by", c.GetString("username")),
		zap.Int("permissions", len(perms)),
		zap.Strings("forced", forced))

	c.JSON(http.StatusOK, gin.H{
		"role": in.ID,
		// Reported back so the person is told what was overridden rather than
		// discovering later that a level they set is not the one stored.
		"forced":  forced,
		"message": savedMessage(forced),
	})
}

// DeleteRole removes a custom role, or resets a built-in to its definition.
func (h *RolesHandler) DeleteRole(c *gin.Context) {
	tenantID := c.GetString("tenant_id")
	id := c.Param("id")

	_, isBuiltIn := middleware.BuiltIn(id)

	// Nobody may be left pointing at a role that does not exist: an unknown
	// role grants nothing, so deleting one in use would silently strip
	// everybody who held it.
	//
	// A built-in is exempt because deleting its row RESTORES the default
	// rather than removing the role — the holders keep a role, and get the
	// original back.
	if !isBuiltIn {
		holders, err := h.store.CountUsersWithRole(tenantID, id)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check who holds this role"})
			return
		}
		if holders > 0 {
			c.JSON(http.StatusConflict, gin.H{
				"error": plural(holders) + " still assigned this role. Move them to " +
					"another role first — deleting it would leave them with no permissions at all.",
				"holders": holders,
			})
			return
		}
	}

	if err := h.store.DeleteRole(tenantID, id); err != nil {
		h.logger.Error("Failed to delete role", zap.String("role", id), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete the role"})
		return
	}

	h.invalidate(tenantID, id)

	message := "Role deleted."
	if isBuiltIn {
		message = "Reset to the built-in definition."
	}
	h.logger.Info("Role removed", zap.String("role", id),
		zap.Bool("built_in_reset", isBuiltIn), zap.String("by", c.GetString("username")))
	c.JSON(http.StatusOK, gin.H{"message": message, "reset": isBuiltIn})
}

func (h *RolesHandler) invalidate(tenantID, roleID string) {
	if h.invalidator != nil {
		h.invalidator.Invalidate(tenantID, roleID)
	}
}

// featureViews is the catalogue, in the order the builder shows it.
func featureViews() []FeatureView {
	out := make([]FeatureView, 0, len(middleware.Features))
	for _, f := range middleware.Features {
		out = append(out, FeatureView{
			Key: f.Key, Name: f.Name, Group: f.Group,
			Manages: f.Manages, PortalOnly: f.PortalOnly,
		})
	}
	return out
}

func encodeLevels(p middleware.Permissions) map[string]string {
	out := make(map[string]string, len(p))
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if p[k] > middleware.LevelNone {
			out[k] = p[k].String()
		}
	}
	return out
}

func savedMessage(forced []string) string {
	if len(forced) == 0 {
		return "Saved."
	}
	return "Saved. Roles and Users were kept at admin on this role: without them " +
		"nobody could change any role again."
}

func plural(n int64) string {
	if n == 1 {
		return "1 person is"
	}
	return itoa(n) + " people are"
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

var errNotSuperAdmin = errors.New("only a super administrator may create or change roles")
