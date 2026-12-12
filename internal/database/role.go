package database

import "time"

// Role is a named set of permissions, scoped to one organisation.
//
// # Why the id is a plain string and not an ObjectID
//
// Because every user in this product already stores a role as a string, and
// the four built-in ids ARE those strings: "super_admin", "company_admin",
// "user", "viewer". So an existing user already points at their role and
// nothing has to be migrated. A custom role gets a slug of its own.
//
// # Why built-in roles live in code and only their EDITS live here
//
// A row exists for a built-in role only once somebody has changed it. A fresh
// installation has no rows at all and works; an installation whose roles
// collection was lost falls back to the definitions in code and works. That
// fallback is also the only way back from an edit that locked something out:
// delete the row, and the original returns.
type Role struct {
	// ID is the value stored on a user's Role field.
	ID string `bson:"_id" json:"id"`

	// TenantID scopes a role to one organisation. Built-in overrides are
	// per-tenant too: one organisation editing "Administrator" must not
	// change it for another.
	TenantID string `bson:"tenant_id" json:"tenant_id"`

	Name        string `bson:"name" json:"name"`
	Description string `bson:"description" json:"description"`

	// BuiltIn marks a row that overrides one of the four defaults. Such a row
	// can be edited and reset, never deleted — deleting it restores the
	// default rather than removing the role.
	BuiltIn bool `bson:"built_in" json:"built_in"`

	// Permissions maps a feature key to a level name ("viewer", "manager",
	// "admin"). Stored as strings rather than numbers so a dump of this
	// collection is readable and so renumbering the levels in code cannot
	// silently change what every stored role grants.
	Permissions map[string]string `bson:"permissions" json:"permissions"`

	CreatedAt time.Time `bson:"created_at" json:"created_at"`
	CreatedBy string    `bson:"created_by" json:"created_by"`
	UpdatedAt time.Time `bson:"updated_at" json:"updated_at"`
	UpdatedBy string    `bson:"updated_by" json:"updated_by"`
}
