package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// Branding images, stored in the database and served from here.
//
// They used to be uploaded to Cloudinary, which made a customer's logo a
// publicly reachable URL on somebody else's service — and made the portal
// unusable in an air-gapped installation, where there is no route to it at
// all. The image now never leaves this deployment.
//
// # Why not simply put the data URI in logo_url
//
// Because /api/branding is public, uncached by design (the settings
// endpoints disable caching deliberately), and read on every page load. A
// base64 logo in that response is a few hundred kilobytes on every page, for
// every user, for ever. Stored as bytes and served from its own endpoint,
// the JSON stays small and the image is cached by the browser permanently.

// maxBrandingImageBytes bounds a decoded image.
//
// Mongo's document limit is 16 MB and base64 adds a third, so the real
// ceiling is far higher than this. The limit is here for the page load, not
// the database: a logo is a logo, and anything approaching a megabyte is
// somebody uploading a photograph by mistake.
const maxBrandingImageBytes = 1 << 20 // 1 MiB

// allowedBrandingTypes are the image types a browser will render in an
// <img> and that cannot carry script.
//
// SVG is deliberately absent. An SVG is a document: it can carry <script>,
// and this one is served from the portal's own origin to every user who
// loads any page. A logo is not worth that.
var allowedBrandingTypes = map[string]bool{
	"image/png":                true,
	"image/jpeg":               true,
	"image/webp":               true,
	"image/gif":                true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
}

// decodedImage is an image taken off a data URI.
type decodedImage struct {
	data        []byte
	contentType string
	hash        string
}

// errNotDataURI means the value is an ordinary URL and should be stored as
// one — an installation that WANTS an external logo is still free to paste a
// link to it.
var errNotDataURI = errors.New("not a data URI")

// decodeDataURI reads "data:image/png;base64,...." into bytes.
func decodeDataURI(value string) (decodedImage, error) {
	if !strings.HasPrefix(value, "data:") {
		return decodedImage{}, errNotDataURI
	}

	meta, payload, found := strings.Cut(strings.TrimPrefix(value, "data:"), ",")
	if !found {
		return decodedImage{}, errors.New("this does not look like an image: the data URI has no comma")
	}
	if !strings.Contains(meta, "base64") {
		return decodedImage{}, errors.New("only base64 data URIs are accepted")
	}

	contentType := strings.ToLower(strings.TrimSpace(strings.Split(meta, ";")[0]))
	if !allowedBrandingTypes[contentType] {
		return decodedImage{}, fmt.Errorf("%q is not an image type this accepts: use PNG, JPEG, WebP, GIF or ICO", contentType)
	}

	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return decodedImage{}, errors.New("the image could not be decoded")
	}
	if len(data) == 0 {
		return decodedImage{}, errors.New("the image is empty")
	}
	if len(data) > maxBrandingImageBytes {
		return decodedImage{}, fmt.Errorf("the image is %d KB; the limit is %d KB — it is loaded on every page",
			len(data)/1024, maxBrandingImageBytes/1024)
	}

	// The hash is the cache key. Content-addressed rather than a timestamp,
	// so re-uploading the same file does not invalidate every browser's copy.
	sum := sha256.Sum256(data)
	return decodedImage{
		data:        data,
		contentType: contentType,
		hash:        hex.EncodeToString(sum[:])[:16],
	}, nil
}

// brandingImageURL is where a stored image is served from.
//
// The hash is on the query string so the response can be cached for ever and
// still change the instant somebody uploads a new logo: the URL itself
// changes, so no cache anywhere has to be told anything.
func brandingImageURL(kind, hash string) string {
	if hash == "" {
		return ""
	}
	return "/api/branding/" + kind + "?v=" + hash
}

// serveBrandingImage writes a stored image.
func serveBrandingImage(c *gin.Context, data []byte, contentType, hash string) {
	if len(data) == 0 {
		// 404 rather than an empty 200: an <img> pointing at a zero-byte
		// response renders as a broken image, which looks like a fault
		// rather than like "no logo is set".
		c.Status(http.StatusNotFound)
		return
	}

	etag := `"` + hash + `"`
	if c.GetHeader("If-None-Match") == etag {
		c.Status(http.StatusNotModified)
		return
	}

	// Immutable: the URL carries the content hash, so this exact URL can
	// never return different bytes. A new logo is a new URL.
	c.Header("Cache-Control", "public, max-age=31536000, immutable")
	c.Header("ETag", etag)
	c.Data(http.StatusOK, contentType, data)
}

// GetBrandingLogo serves the stored logo.
func (h *BrandingHandler) GetBrandingLogo(c *gin.Context) {
	cfg, err := h.store.GetBranding()
	if err != nil || cfg == nil {
		c.Status(http.StatusNotFound)
		return
	}
	serveBrandingImage(c, cfg.LogoData, cfg.LogoType, cfg.LogoHash)
}

// GetBrandingFavicon serves the stored favicon.
func (h *BrandingHandler) GetBrandingFavicon(c *gin.Context) {
	cfg, err := h.store.GetBranding()
	if err != nil || cfg == nil {
		c.Status(http.StatusNotFound)
		return
	}
	serveBrandingImage(c, cfg.FaviconData, cfg.FaviconType, cfg.FaviconHash)
}

// applyBrandingImage stores whatever the portal sent for one image.
//
// Three cases, and the middle one is the one that used to go wrong:
//
//	a data URI  — decoded, stored, and the URL rewritten to point here
//	empty       — the image is REMOVED, bytes and all
//	anything else — kept as an ordinary URL, with any stored bytes dropped
//
// Removing has to clear the bytes as well as the URL. Clearing only the URL
// would leave /api/branding/logo serving a logo somebody had deleted, which
// is the same shape of bug the struct's own comment warns about for $set.
func applyBrandingImage(value, kind string, url *string, data *[]byte, contentType, hash *string) error {
	// "This is the image you already have."
	//
	// The portal reads the current logo_url into its form and sends it back
	// on every save, so an unchanged logo arrives as a link to THIS endpoint
	// — and the portal resolves it against the API origin first, so it
	// arrives absolute. Without this, saving any other setting would be read
	// as "replace the stored image with an external URL", drop the bytes,
	// and leave the page pointing at an endpoint that now has nothing to
	// serve. Changing the product name would delete the logo.
	if isOwnBrandingImageURL(value, kind) {
		return nil
	}

	decoded, err := decodeDataURI(value)
	switch {
	case err == nil:
		*data = decoded.data
		*contentType = decoded.contentType
		*hash = decoded.hash
		*url = brandingImageURL(kind, decoded.hash)
		return nil

	case errors.Is(err, errNotDataURI):
		// An ordinary URL, or an empty string meaning "remove it". Either
		// way nothing is stored here any more.
		*data = nil
		*contentType = ""
		*hash = ""
		*url = value
		return nil

	default:
		return err
	}
}

// isOwnBrandingImageURL reports whether a value points at an image this
// service is already serving.
//
// Matched on the path rather than on the whole URL because the portal
// resolves it against the API origin before sending it back, and that origin
// is whatever the deployment is configured with — it cannot be known here.
func isOwnBrandingImageURL(value, kind string) bool {
	return strings.Contains(value, "/api/branding/"+kind+"?v=")
}
