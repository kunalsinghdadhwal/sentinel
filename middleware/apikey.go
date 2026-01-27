package middleware

import (
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"gorm.io/gorm"
)

// APIKeyMiddleware creates middleware for API key authentication
func APIKeyMiddleware(db *gorm.DB) gin.HandlerFunc {
	repo := models.NewAPIKeyRepository(db)

	return func(c *gin.Context) {
		// Get API key from header
		apiKey := c.GetHeader("X-API-Key")
		if apiKey == "" {
			// Try Authorization header with "ApiKey" scheme
			authHeader := c.GetHeader("Authorization")
			if strings.HasPrefix(authHeader, "ApiKey ") {
				apiKey = strings.TrimPrefix(authHeader, "ApiKey ")
			}
		}

		if apiKey == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "API key required. Provide X-API-Key header or Authorization: ApiKey <key>",
			})
			c.Abort()
			return
		}

		// Hash the provided key and look it up
		keyHash := models.HashAPIKey(apiKey)
		key, err := repo.FindByHash(keyHash)
		if err != nil {
			log.Printf("Invalid API key attempt: %s...", apiKey[:min(11, len(apiKey))])
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid API key",
			})
			c.Abort()
			return
		}

		// Check if key is valid
		if !key.IsValid() {
			var reason string
			if key.IsRevoked() {
				reason = "API key has been revoked"
			} else if key.IsExpired() {
				reason = "API key has expired"
			}
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": reason,
			})
			c.Abort()
			return
		}

		// Update last used timestamp (async to not block request)
		go func() {
			if err := repo.UpdateLastUsed(key.ID); err != nil {
				log.Printf("Failed to update API key last used: %v", err)
			}
		}()

		// Get the user associated with this API key
		var user models.User
		if err := db.First(&user, key.UserID).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "User not found for API key",
			})
			c.Abort()
			return
		}

		// Check if user is active
		if !user.IsActive {
			c.JSON(http.StatusForbidden, gin.H{
				"error": "User account is deactivated",
			})
			c.Abort()
			return
		}

		// Set user info in context
		c.Set("user_id", user.ID)
		c.Set("username", user.Username)
		c.Set("role", user.Role)
		c.Set("api_key_id", key.ID)
		c.Set("auth_method", "api_key")

		log.Printf("API key authenticated: user=%s, key=%s", user.Username, key.KeyPrefix)

		c.Next()
	}
}

// OptionalAPIKeyMiddleware tries API key auth but doesn't require it
func OptionalAPIKeyMiddleware(db *gorm.DB) gin.HandlerFunc {
	repo := models.NewAPIKeyRepository(db)

	return func(c *gin.Context) {
		apiKey := c.GetHeader("X-API-Key")
		if apiKey == "" {
			authHeader := c.GetHeader("Authorization")
			if strings.HasPrefix(authHeader, "ApiKey ") {
				apiKey = strings.TrimPrefix(authHeader, "ApiKey ")
			}
		}

		if apiKey == "" {
			c.Next()
			return
		}

		keyHash := models.HashAPIKey(apiKey)
		key, err := repo.FindByHash(keyHash)
		if err != nil || !key.IsValid() {
			c.Next()
			return
		}

		var user models.User
		if err := db.First(&user, key.UserID).Error; err != nil || !user.IsActive {
			c.Next()
			return
		}

		// Update last used
		go func() {
			repo.UpdateLastUsed(key.ID)
		}()

		c.Set("user_id", user.ID)
		c.Set("username", user.Username)
		c.Set("role", user.Role)
		c.Set("api_key_id", key.ID)
		c.Set("auth_method", "api_key")

		c.Next()
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
