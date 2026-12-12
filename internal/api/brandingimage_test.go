package api

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A 1x1 PNG, as a browser would produce it from FileReader.readAsDataURL.
const tinyPNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="

func TestADataURIIsStoredAsBytes(t *testing.T) {
	var url, contentType, hash string
	var data []byte

	if err := applyBrandingImage(tinyPNG, "logo", &url, &data, &contentType, &hash); err != nil {
		t.Fatal(err)
	}

	if len(data) == 0 {
		t.Error("the image was not stored")
	}
	if contentType != "image/png" {
		t.Errorf("content type = %q", contentType)
	}
	if hash == "" {
		t.Error("no hash was computed, so the image could not be cached")
	}
	// The URL points at this service, not at anybody else's.
	if !strings.HasPrefix(url, "/api/branding/logo?v=") {
		t.Errorf("url = %q; it must point at this deployment", url)
	}
	if !strings.Contains(url, hash) {
		t.Errorf("url %q does not carry the content hash, so a new logo would be "+
			"served from cache as the old one", url)
	}
}

// Removing a logo has to remove the IMAGE, not just the link to it.
//
// Clearing only the URL would leave /api/branding/logo serving a logo
// somebody had deleted — reachable by anybody, on a public endpoint, after
// being told it was gone.
func TestRemovingALogoClearsTheStoredImage(t *testing.T) {
	url, contentType, hash := "/api/branding/logo?v=abc", "image/png", "abc"
	data := []byte{1, 2, 3}

	if err := applyBrandingImage("", "logo", &url, &data, &contentType, &hash); err != nil {
		t.Fatal(err)
	}

	if len(data) != 0 {
		t.Error("the image is still in the database after being removed")
	}
	if contentType != "" || hash != "" {
		t.Errorf("leftovers: type=%q hash=%q", contentType, hash)
	}
	if url != "" {
		t.Errorf("url = %q, want empty", url)
	}
}

// An installation that genuinely wants an externally hosted logo can still
// paste a link. What no longer happens is this product uploading anywhere.
func TestAnOrdinaryURLIsKeptAndDropsAnyStoredImage(t *testing.T) {
	url, contentType, hash := "/api/branding/logo?v=abc", "image/png", "abc"
	data := []byte{1, 2, 3}

	if err := applyBrandingImage("https://example.com/logo.png", "logo",
		&url, &data, &contentType, &hash); err != nil {
		t.Fatal(err)
	}

	if url != "https://example.com/logo.png" {
		t.Errorf("url = %q", url)
	}
	if len(data) != 0 {
		t.Error("switching to an external URL left the old image in the database")
	}
}

// An SVG is a document: it can carry <script>, and this is served from the
// portal's own origin to every user who loads any page, signed in or not.
// A logo is not worth that.
func TestAnSVGIsRefused(t *testing.T) {
	svg := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(
		[]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))

	var url, contentType, hash string
	var data []byte
	err := applyBrandingImage(svg, "logo", &url, &data, &contentType, &hash)

	if err == nil {
		t.Fatal("an SVG was accepted as a logo")
	}
	if len(data) != 0 {
		t.Error("the refused image was stored anyway")
	}
}

func TestTheAcceptedTypesAreImagesOnly(t *testing.T) {
	for _, contentType := range []string{"text/html", "application/javascript", "image/svg+xml"} {
		payload := "data:" + contentType + ";base64," + base64.StdEncoding.EncodeToString([]byte("x"))
		if _, err := decodeDataURI(payload); err == nil {
			t.Errorf("%s was accepted", contentType)
		}
	}
	for _, contentType := range []string{"image/png", "image/jpeg", "image/webp", "image/x-icon"} {
		payload := "data:" + contentType + ";base64," + base64.StdEncoding.EncodeToString([]byte("x"))
		if _, err := decodeDataURI(payload); err != nil {
			t.Errorf("%s was refused: %v", contentType, err)
		}
	}
}

// The limit is for the PAGE LOAD, not the database: this is read on every
// page by every user. The message says the size so somebody can act on it.
func TestAnOversizedImageIsRefusedWithItsSize(t *testing.T) {
	big := make([]byte, maxBrandingImageBytes+1)
	payload := "data:image/png;base64," + base64.StdEncoding.EncodeToString(big)

	_, err := decodeDataURI(payload)
	if err == nil {
		t.Fatal("an oversized image was accepted")
	}
	if !strings.Contains(err.Error(), "KB") {
		t.Errorf("the message does not say the size: %v", err)
	}
}

func TestMalformedDataIsRefused(t *testing.T) {
	for _, bad := range []string{
		"data:image/png;base64",          // no comma
		"data:image/png,not-base64-here", // not base64
		"data:image/png;base64,!!!!",     // not decodable
		"data:image/png;base64,",         // empty
	} {
		if _, err := decodeDataURI(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// The hash is content-addressed, so re-uploading the same file does not
// invalidate every browser's cached copy.
func TestTheSameImageKeepsTheSameURL(t *testing.T) {
	first, err := decodeDataURI(tinyPNG)
	if err != nil {
		t.Fatal(err)
	}
	second, err := decodeDataURI(tinyPNG)
	if err != nil {
		t.Fatal(err)
	}
	if first.hash != second.hash {
		t.Error("the same image produced two hashes, so every upload would bust every cache")
	}
}

// Saving any other setting must not delete the logo.
//
// The portal reads the current logo_url into its form and sends it back on
// every save — resolved against the API origin, so it arrives absolute.
// Treated as "an external URL", that would drop the stored bytes and leave
// the page pointing at an endpoint with nothing to serve: changing the
// product name would delete the logo.
func TestSavingAnUnchangedLogoKeepsTheImage(t *testing.T) {
	for _, sentBack := range []string{
		"/api/branding/logo?v=abc123",
		"http://localhost:8080/api/branding/logo?v=abc123",
		"https://portal.example.com/api/branding/logo?v=abc123",
	} {
		url, contentType, hash := "/api/branding/logo?v=abc123", "image/png", "abc123"
		data := []byte{1, 2, 3}

		if err := applyBrandingImage(sentBack, "logo", &url, &data, &contentType, &hash); err != nil {
			t.Fatalf("%s: %v", sentBack, err)
		}

		if len(data) != 3 {
			t.Errorf("%s: the stored image was dropped on an unchanged save", sentBack)
		}
		if hash != "abc123" || contentType != "image/png" {
			t.Errorf("%s: hash=%q type=%q were lost", sentBack, hash, contentType)
		}
	}
}

// And the favicon's own path, so the two cannot be confused.
func TestTheFaviconPathIsNotMistakenForTheLogo(t *testing.T) {
	url, contentType, hash := "", "", ""
	var data []byte

	// A favicon URL arriving in the LOGO slot is an external URL as far as
	// the logo is concerned, and must not be treated as "unchanged".
	if err := applyBrandingImage("/api/branding/favicon?v=zzz", "logo",
		&url, &data, &contentType, &hash); err != nil {
		t.Fatal(err)
	}
	if url != "/api/branding/favicon?v=zzz" {
		t.Errorf("url = %q", url)
	}
}
