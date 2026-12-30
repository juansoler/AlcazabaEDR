package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// constantTimeKeyEqual compares two secrets in constant time without leaking
// their lengths via early-exit byte slice length checks.
func constantTimeKeyEqual(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	h1 := sha256.Sum256([]byte(provided))
	h2 := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(h1[:], h2[:]) == 1
}

// deriveAgentAPIKey returns a least-privilege token for endpoint agents
// (SENTINEL_AGENT_KEY when set, or deterministically derived via HMAC-SHA256
// from the admin key). It is valid exclusively on read-only deployment and
// rule-bundle routes so an unprivileged user on an endpoint cannot invoke
// administrative, destructive, or fleet-wide APIs.
func deriveAgentAPIKey(adminKey string) string {
	if explicit := strings.TrimSpace(os.Getenv("SENTINEL_AGENT_KEY")); explicit != "" {
		return explicit
	}
	if adminKey == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(adminKey))
	_, _ = mac.Write([]byte("sentinel-agent-readonly-deploy-v1"))
	return hex.EncodeToString(mac.Sum(nil))[:48]
}

func isAgentAllowedRoute(method, path string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	return strings.HasPrefix(path, "/api/v1/deploy/") || path == "/api/v1/rules/yara/bundle"
}

const packageTokenPrefix = "pkt1."

// extractPackageIDFromDownloadPath strictly parses /api/v1/fleet/packages/<id>/download.
func extractPackageIDFromDownloadPath(path string) (string, bool) {
	const prefix = "/api/v1/fleet/packages/"
	const suffix = "/download"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	pkgID := path[len(prefix) : len(path)-len(suffix)]
	if pkgID == "" || strings.ContainsAny(pkgID, `/\`) || pkgID == "." || pkgID == ".." {
		return "", false
	}
	return pkgID, true
}

// mintPackageDownloadToken creates an HMAC-signed, short-lived download token
// scoped to a single package ID and host ID so agents never receive the master
// admin API key during fleet software deployment jobs.
func mintPackageDownloadToken(adminKey, pkgID, hostID string, ttl time.Duration) string {
	if adminKey == "" || pkgID == "" || hostID == "" {
		return ""
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	exp := time.Now().Add(ttl).Unix()
	mac := hmac.New(sha256.New, []byte(adminKey))
	_, _ = mac.Write([]byte("sentinel-pkg-dl-v1|" + pkgID + "|" + hostID + "|" + strconv.FormatInt(exp, 10)))
	sig := hex.EncodeToString(mac.Sum(nil))
	return packageTokenPrefix + pkgID + "." + hostID + "." + strconv.FormatInt(exp, 10) + "." + sig
}

// validatePackageDownloadToken verifies a pkt1.* token against the expected
// package ID, expiration time, and server HMAC key.
func validatePackageDownloadToken(adminKey, token, expectedPkgID string, now time.Time) bool {
	if adminKey == "" || expectedPkgID == "" || !strings.HasPrefix(token, packageTokenPrefix) {
		return false
	}
	rest := strings.TrimPrefix(token, packageTokenPrefix)
	parts := strings.Split(rest, ".")
	if len(parts) != 4 {
		return false
	}
	pkgID, hostID, expStr, sigHex := parts[0], parts[1], parts[2], parts[3]
	if pkgID != expectedPkgID || hostID == "" {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.Unix() > exp {
		return false
	}
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || len(gotSig) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(adminKey))
	_, _ = mac.Write([]byte("sentinel-pkg-dl-v1|" + pkgID + "|" + hostID + "|" + expStr))
	return hmac.Equal(gotSig, mac.Sum(nil))
}

func handlePackageDownloadTokenAuth(c *gin.Context, adminKey, token string) bool {
	if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "package download token is restricted to GET/HEAD package downloads",
		})
		return true
	}
	pkgID, ok := extractPackageIDFromDownloadPath(c.Request.URL.Path)
	if !ok {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "package download token is restricted to /api/v1/fleet/packages/:id/download",
		})
		return true
	}
	if !validatePackageDownloadToken(adminKey, token, pkgID, time.Now()) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "invalid or expired package download token",
		})
		return true
	}
	c.Set("auth_role", "agent")
	c.Set("auth_username", "pkg-token")
	c.Set("auth_method", "package_token")
	c.Next()
	return true
}

// apiKeyAuth returns a middleware that validates the X-API-Key header
// (or the "api_key" query parameter) against the admin API key, while allowing
// the least-privilege agent key solely on agent bootstrap/update/rule routes
// and ephemeral pkt1.* tokens solely on matching package download routes.
func apiKeyAuth(apiKey string) gin.HandlerFunc {
	agentKey := deriveAgentAPIKey(apiKey)
	return func(c *gin.Context) {
		pkgToken := c.GetHeader("X-Package-Token")
		if pkgToken == "" {
			pkgToken = c.Query("pkg_token")
		}
		key := c.GetHeader("X-API-Key")
		if key == "" {
			key = c.Query("api_key")
		}
		if pkgToken != "" {
			handlePackageDownloadTokenAuth(c, apiKey, pkgToken)
			return
		}
		if strings.HasPrefix(key, packageTokenPrefix) {
			handlePackageDownloadTokenAuth(c, apiKey, key)
			return
		}

		if constantTimeKeyEqual(key, apiKey) {
			c.Set("auth_role", "admin")
			c.Next()
			return
		}
		if agentKey != "" && constantTimeKeyEqual(key, agentKey) {
			if isAgentAllowedRoute(c.Request.Method, c.Request.URL.Path) {
				c.Set("auth_role", "agent")
				c.Next()
				return
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "agent key is restricted to read-only deployment and rule bundle endpoints",
			})
			return
		}

		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "missing or invalid API key",
		})
	}
}

// loadAPIKey reads SENTINEL_API_KEY from the environment. If unset, it
// generates a random key for the session and logs it, so local development
// keeps working without hardcoded credentials.
func loadAPIKey() string {
	if key := os.Getenv("SENTINEL_API_KEY"); key != "" {
		log.Println("API authentication enabled (key from SENTINEL_API_KEY)")
		return key
	}

	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("Failed to generate API key: %v", err)
	}
	key := hex.EncodeToString(buf)
	log.Printf("WARNING: SENTINEL_API_KEY not set. Generated temporary API key: %s", key)
	log.Println("Set SENTINEL_API_KEY to use a fixed key. The UI needs it as NEXT_PUBLIC_API_KEY.")
	return key
}

func extractBearerToken(c *gin.Context) string {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	if q := strings.TrimSpace(c.Query("token")); q != "" {
		return q
	}
	return ""
}

func isViewerAllowedMutation(method, path string) bool {
	if method == http.MethodPost && path == "/api/v1/auth/logout" {
		return true
	}
	if method == http.MethodPut && path == "/api/v1/auth/password" {
		return true
	}
	return false
}

// combinedAuth authenticates requests using either X-API-Key (?api_key=) for
// automation/agents or Authorization: Bearer <token> (?token=) for user sessions.
// Viewer sessions are strictly restricted to read-only (GET/HEAD) routes except
// logout and changing their own password.
func combinedAuth(apiKey string, userMgr *UserManager) gin.HandlerFunc {
	agentKey := deriveAgentAPIKey(apiKey)
	return func(c *gin.Context) {
		pkgToken := c.GetHeader("X-Package-Token")
		if pkgToken == "" {
			pkgToken = c.Query("pkg_token")
		}
		if pkgToken != "" {
			handlePackageDownloadTokenAuth(c, apiKey, pkgToken)
			return
		}
		key := c.GetHeader("X-API-Key")
		if key == "" {
			key = c.Query("api_key")
		}
		if key != "" {
			if strings.HasPrefix(key, packageTokenPrefix) {
				handlePackageDownloadTokenAuth(c, apiKey, key)
				return
			}
			if constantTimeKeyEqual(key, apiKey) {
				c.Set("auth_role", RoleAdmin)
				c.Set("auth_username", "api-key")
				c.Set("auth_method", "api_key")
				c.Next()
				return
			}
			if agentKey != "" && constantTimeKeyEqual(key, agentKey) {
				if isAgentAllowedRoute(c.Request.Method, c.Request.URL.Path) {
					c.Set("auth_role", "agent")
					c.Set("auth_username", "agent")
					c.Set("auth_method", "agent_key")
					c.Next()
					return
				}
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": "agent key is restricted to read-only deployment and rule bundle endpoints",
				})
				return
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "missing or invalid API key",
			})
			return
		}

		if userMgr != nil {
			if token := extractBearerToken(c); token != "" {
				user, err := userMgr.ValidateToken(c.Request.Context(), token)
				if err != nil {
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
						"error": "sesión inválida o expirada",
					})
					return
				}
				if user.Role == RoleViewer && c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
					if !isViewerAllowedMutation(c.Request.Method, c.Request.URL.Path) {
						c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
							"error": "tu rol de solo lectura no permite modificar recursos",
						})
						return
					}
				}
				c.Set("auth_role", user.Role)
				c.Set("auth_user_id", user.ID)
				c.Set("auth_username", user.Username)
				c.Set("auth_method", "session")
				c.Next()
				return
			}
		}

		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "autenticación requerida",
		})
	}
}

// requireAdmin allows only callers authenticated with the admin role.
func requireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("auth_role") != RoleAdmin {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "se requieren permisos de administrador",
			})
			return
		}
		c.Next()
	}
}
