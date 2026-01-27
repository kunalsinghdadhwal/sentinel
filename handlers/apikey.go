package handlers

import (
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	"gorm.io/gorm"
)

// APIKeyHandler handles API key management
type APIKeyHandler struct {
	DB           *gorm.DB
	APIKeyRepo   *models.APIKeyRepository
	AuditService *services.AuditService
}

// NewAPIKeyHandler creates a new API key handler
func NewAPIKeyHandler(db *gorm.DB, auditService *services.AuditService) *APIKeyHandler {
	return &APIKeyHandler{
		DB:           db,
		APIKeyRepo:   models.NewAPIKeyRepository(db),
		AuditService: auditService,
	}
}

// CreateAPIKeyForm represents API key creation input
type CreateAPIKeyForm struct {
	Name       string `form:"name" binding:"required,min=1,max=100"`
	ExpiresIn  string `form:"expires_in"` // "30d", "90d", "1y", "never"
}

// ShowAPIKeys renders the API key management page
func (h *APIKeyHandler) ShowAPIKeys(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")
	role := c.GetString("role")

	keys, err := h.APIKeyRepo.FindByUserID(userID)
	if err != nil {
		log.Printf("Error fetching API keys: %v", err)
	}

	c.HTML(http.StatusOK, "api_keys.html", gin.H{
		"title":    "API Keys - IAM Demo",
		"username": username,
		"role":     role,
		"isAdmin":  role == "admin",
		"apiKeys":  keys,
	})
}

// CreateAPIKey creates a new API key
func (h *APIKeyHandler) CreateAPIKey(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	var form CreateAPIKeyForm
	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "api_keys.html", gin.H{
			"title": "API Keys - IAM Demo",
			"error": "Please provide a name for the API key",
		})
		return
	}

	// Check limit (max 10 active keys per user)
	count, _ := h.APIKeyRepo.CountActiveForUser(userID)
	if count >= 10 {
		c.HTML(http.StatusBadRequest, "api_keys.html", gin.H{
			"title": "API Keys - IAM Demo",
			"error": "Maximum of 10 active API keys allowed. Please revoke an existing key first.",
		})
		return
	}

	// Generate API key
	plainKey, keyHash, keyPrefix, err := models.GenerateAPIKey()
	if err != nil {
		log.Printf("Error generating API key: %v", err)
		c.HTML(http.StatusInternalServerError, "api_keys.html", gin.H{
			"title": "API Keys - IAM Demo",
			"error": "Failed to generate API key",
		})
		return
	}

	// Calculate expiration
	var expiresAt *time.Time
	switch form.ExpiresIn {
	case "30d":
		t := time.Now().Add(30 * 24 * time.Hour)
		expiresAt = &t
	case "90d":
		t := time.Now().Add(90 * 24 * time.Hour)
		expiresAt = &t
	case "1y":
		t := time.Now().Add(365 * 24 * time.Hour)
		expiresAt = &t
	// "never" or empty = no expiration
	}

	// Create API key record
	apiKey := &models.APIKey{
		UserID:    userID,
		Name:      form.Name,
		KeyHash:   keyHash,
		KeyPrefix: keyPrefix,
		ExpiresAt: expiresAt,
	}

	if err := h.APIKeyRepo.Create(apiKey); err != nil {
		log.Printf("Error creating API key: %v", err)
		c.HTML(http.StatusInternalServerError, "api_keys.html", gin.H{
			"title": "API Keys - IAM Demo",
			"error": "Failed to create API key",
		})
		return
	}

	h.AuditService.LogAPIKeyCreated(c, userID, username, form.Name)

	// Fetch updated list
	keys, _ := h.APIKeyRepo.FindByUserID(userID)

	c.HTML(http.StatusOK, "api_keys.html", gin.H{
		"title":      "API Keys - IAM Demo",
		"username":   username,
		"apiKeys":    keys,
		"newKey":     plainKey,
		"newKeyName": form.Name,
		"success":    "API key created successfully. Copy it now - it won't be shown again!",
	})
}

// RevokeAPIKey revokes an API key
func (h *APIKeyHandler) RevokeAPIKey(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	keyIDStr := c.Param("id")
	keyID, err := strconv.ParseUint(keyIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid key ID"})
		return
	}

	// Verify ownership
	key, err := h.APIKeyRepo.FindByID(uint(keyID))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "API key not found"})
		return
	}

	if key.UserID != userID {
		c.JSON(http.StatusForbidden, gin.H{"error": "Access denied"})
		return
	}

	// Revoke the key
	if err := h.APIKeyRepo.Revoke(uint(keyID)); err != nil {
		log.Printf("Error revoking API key: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke API key"})
		return
	}

	h.AuditService.LogAPIKeyRevoked(c, userID, username, uint(keyID))

	// Check if this is an API request or web request
	if c.GetHeader("Accept") == "application/json" {
		c.JSON(http.StatusOK, gin.H{"message": "API key revoked successfully"})
	} else {
		c.Redirect(http.StatusSeeOther, "/api-keys?revoked=true")
	}
}

// ListAPIKeysJSON returns API keys as JSON (for API access)
func (h *APIKeyHandler) ListAPIKeysJSON(c *gin.Context) {
	userID := c.GetUint("user_id")

	keys, err := h.APIKeyRepo.FindByUserID(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch API keys"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"api_keys": keys})
}

// CreateAPIKeyJSON creates an API key via JSON API
func (h *APIKeyHandler) CreateAPIKeyJSON(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	var req struct {
		Name      string `json:"name" binding:"required"`
		ExpiresIn string `json:"expires_in"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name is required"})
		return
	}

	// Check limit
	count, _ := h.APIKeyRepo.CountActiveForUser(userID)
	if count >= 10 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Maximum of 10 active API keys allowed"})
		return
	}

	// Generate API key
	plainKey, keyHash, keyPrefix, err := models.GenerateAPIKey()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate API key"})
		return
	}

	// Calculate expiration
	var expiresAt *time.Time
	switch req.ExpiresIn {
	case "30d":
		t := time.Now().Add(30 * 24 * time.Hour)
		expiresAt = &t
	case "90d":
		t := time.Now().Add(90 * 24 * time.Hour)
		expiresAt = &t
	case "1y":
		t := time.Now().Add(365 * 24 * time.Hour)
		expiresAt = &t
	}

	apiKey := &models.APIKey{
		UserID:    userID,
		Name:      req.Name,
		KeyHash:   keyHash,
		KeyPrefix: keyPrefix,
		ExpiresAt: expiresAt,
	}

	if err := h.APIKeyRepo.Create(apiKey); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create API key"})
		return
	}

	h.AuditService.LogAPIKeyCreated(c, userID, username, req.Name)

	c.JSON(http.StatusCreated, gin.H{
		"api_key": plainKey,
		"name":    req.Name,
		"prefix":  keyPrefix,
		"expires": expiresAt,
		"message": "Store this key securely - it won't be shown again",
	})
}
