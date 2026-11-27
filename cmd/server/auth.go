package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
)

// apiKeyAuth returns a middleware that validates the X-API-Key header
// (or the "api_key" query parameter, used by WebSocket clients that
// cannot set headers) against the configured API key.
func apiKeyAuth(apiKey string) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := c.GetHeader("X-API-Key")
		if key == "" {
			key = c.Query("api_key")
		}

		if subtle.ConstantTimeCompare([]byte(key), []byte(apiKey)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "missing or invalid API key",
			})
			return
		}
		c.Next()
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
