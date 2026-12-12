package database

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Roles: named permission sets, scoped to an organisation.

const rolesCollection = "roles"

// GetRole returns one role, or nil when there is no row for it.
//
// Nil is not an error and callers rely on it: a built-in role has no row
// until somebody edits it, so "not found" means "use the definition in code".
func (s *Store) GetRole(tenantID, id string) (*Role, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var role Role
	err := s.db.database.Collection(rolesCollection).
		FindOne(ctx, bson.M{"_id": id, "tenant_id": tenantID}).Decode(&role)
	if err == mongo.ErrNoDocuments {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &role, nil
}

// ListRoles returns every stored role for an organisation.
//
// Only the rows: the four built-ins are added by the caller from their
// definitions in code, because a built-in nobody has edited has no row and
// would otherwise be missing from the list it is supposed to head.
func (s *Store) ListRoles(tenantID string) ([]*Role, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cursor, err := s.db.database.Collection(rolesCollection).
		Find(ctx, bson.M{"tenant_id": tenantID}, options.Find().SetSort(bson.M{"name": 1}))
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var out []*Role
	if err := cursor.All(ctx, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpsertRole writes a role.
//
// created_at and created_by are written only on insert, so editing a role
// does not rewrite its history as this morning's.
func (s *Store) UpsertRole(role *Role) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	now := time.Now()
	role.UpdatedAt = now

	_, err := s.db.database.Collection(rolesCollection).UpdateOne(
		ctx,
		bson.M{"_id": role.ID, "tenant_id": role.TenantID},
		bson.M{
			"$set": bson.M{
				"tenant_id":   role.TenantID,
				"name":        role.Name,
				"description": role.Description,
				"built_in":    role.BuiltIn,
				"permissions": role.Permissions,
				"updated_at":  now,
				"updated_by":  role.UpdatedBy,
			},
			"$setOnInsert": bson.M{
				"created_at": now,
				"created_by": role.UpdatedBy,
			},
		},
		options.Update().SetUpsert(true),
	)
	return err
}

// DeleteRole removes a role's row.
//
// For a custom role this removes the role. For a built-in override it RESETS
// the role to the definition in code, which is the only way back from an edit
// that went wrong — and the reason the defaults are not seeded as rows.
func (s *Store) DeleteRole(tenantID, id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := s.db.database.Collection(rolesCollection).
		DeleteOne(ctx, bson.M{"_id": id, "tenant_id": tenantID})
	return err
}

// CountUsersWithRole reports how many people hold a role.
//
// Used before a delete, and shown beside every role. A role cannot be deleted
// while anybody holds it: their Role field would point at nothing, and an
// unknown role grants nothing — so deleting a role would silently strip
// everybody who had it.
func (s *Store) CountUsersWithRole(tenantID, id string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	return s.db.database.Collection("users").
		CountDocuments(ctx, bson.M{"tenant_id": tenantID, "role": id})
}
