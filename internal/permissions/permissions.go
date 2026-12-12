// Package permissions resolves what a role grants.
//
// Its own package, not internal/services, because middleware already imports
// services for the JWT and this needs to import middleware for the feature
// catalogue — which would be a cycle. Nothing imports this except main, which
// hands the resolver to middleware as a function, so the dependency only ever
// points one way.
package permissions

import (
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/vsay/vsay-auth/internal/database"
	"github.com/vsay/vsay-auth/internal/middleware"
)

// Service answers "what does this role grant", on the authorisation
// path of every request.
//
// # Why this is resolved per request and not read from the token
//
// The role is signed into a JWT that lives for twenty-four hours. If the
// permissions travelled in the token, an administrator taking somebody's
// access away would be telling them to come back tomorrow — and a permission
// system that cannot revoke within a day is not one. The API-key path in
// middleware/auth.go already re-reads the user for exactly this reason.
//
// # Why there is a cache, and why the TTL is short
//
// Per request means per request: a database round trip on every call in the
// product is not affordable. The TTL is deliberately short because the thing
// it delays is the one thing this service exists to make prompt. A write
// invalidates immediately, so the TTL only matters for a change made in
// another process — a second gateway behind a load balancer — where a few
// seconds of staleness is the cost of not needing them to talk to each other.
type Service struct {
	store  *database.Store
	logger *zap.Logger

	mu    sync.RWMutex
	cache map[string]cachedPermissions
	ttl   time.Duration
	nowFn func() time.Time
}

type cachedPermissions struct {
	perms middleware.Permissions
	until time.Time
}

// permissionCacheTTL is how long a resolved role is reused.
const permissionCacheTTL = 15 * time.Second

// NewPermissionService builds the resolver.
func New(store *database.Store, logger *zap.Logger) *Service {
	return &Service{
		store:  store,
		logger: logger,
		cache:  map[string]cachedPermissions{},
		ttl:    permissionCacheTTL,
		nowFn:  time.Now,
	}
}

// Resolve returns what a role grants, or nil to fall back to the built-in
// definition.
//
// Nil rather than an empty set on every failure path, and the distinction
// matters: an empty set means "this role grants nothing", while nil means
// "this service has nothing to say" and lets the built-in definition answer.
// A database that is briefly unreachable must not lock every administrator
// out of the product.
func (s *Service) Resolve(tenantID, roleID string) middleware.Permissions {
	if roleID == "" {
		return nil
	}

	key := tenantID + "\x00" + roleID
	now := s.nowFn()

	s.mu.RLock()
	entry, ok := s.cache[key]
	s.mu.RUnlock()
	if ok && now.Before(entry.until) {
		return entry.perms
	}

	role, err := s.store.GetRole(tenantID, roleID)
	if err != nil {
		// Not cached: a failure must not be remembered for the next fifteen
		// seconds of requests.
		s.logger.Warn("Could not read a role; falling back to its built-in definition",
			zap.String("tenant_id", tenantID), zap.String("role", roleID), zap.Error(err))
		return nil
	}

	var perms middleware.Permissions
	if role != nil {
		perms = decodePermissions(role.Permissions)
	}

	// A nil result is cached too. "This role has no row" is a real answer and
	// the common one — every built-in nobody has edited — so not caching it
	// would mean a database read on almost every request in the product.
	s.mu.Lock()
	s.cache[key] = cachedPermissions{perms: perms, until: now.Add(s.ttl)}
	s.mu.Unlock()

	return perms
}

// Invalidate drops a role from the cache, so a write takes effect on the very
// next request rather than within the TTL.
func (s *Service) Invalidate(tenantID, roleID string) {
	s.mu.Lock()
	delete(s.cache, tenantID+"\x00"+roleID)
	s.mu.Unlock()
}

// decodePermissions turns the stored string levels into the ordered ones.
//
// Clean() drops anything this build does not recognise: a feature renamed in
// code leaves rows carrying the old key, and a stale key must not keep
// granting what it used to under a name nothing checks any more. An
// unrecognised LEVEL parses to none for the same reason.
func decodePermissions(stored map[string]string) middleware.Permissions {
	out := make(middleware.Permissions, len(stored))
	for feature, level := range stored {
		out[feature] = middleware.ParseLevel(level)
	}
	return out.Clean()
}

// EncodePermissions turns resolved levels back into the stored strings.
func EncodePermissions(p middleware.Permissions) map[string]string {
	out := make(map[string]string, len(p))
	for feature, level := range p {
		if level > middleware.LevelNone {
			out[feature] = level.String()
		}
	}
	return out
}
