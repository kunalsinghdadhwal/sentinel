package models

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"gorm.io/gorm"
)

// APIKey represents a user-generated API key
type APIKey struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	CreatedAt   time.Time  `json:"created_at"`
	UserID      uint       `gorm:"index;not null" json:"user_id"`
	Name        string     `gorm:"not null" json:"name"`
	KeyHash     string     `gorm:"uniqueIndex;not null" json:"-"` // SHA-256 hash of the key
	KeyPrefix   string     `gorm:"not null" json:"key_prefix"`    // First 8 chars for identification
	Permissions string     `gorm:"type:text" json:"permissions"`  // Comma-separated permissions
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	User        User       `gorm:"foreignKey:UserID" json:"-"`
}

// TableName specifies the table name for APIKey
func (APIKey) TableName() string {
	return "api_keys"
}

// IsExpired checks if the API key has expired
func (k *APIKey) IsExpired() bool {
	if k.ExpiresAt == nil {
		return false
	}
	return time.Now().After(*k.ExpiresAt)
}

// IsRevoked checks if the API key has been revoked
func (k *APIKey) IsRevoked() bool {
	return k.RevokedAt != nil
}

// IsValid checks if the API key is valid (not expired and not revoked)
func (k *APIKey) IsValid() bool {
	return !k.IsExpired() && !k.IsRevoked()
}

// GenerateAPIKey generates a new API key and returns the plain text key
func GenerateAPIKey() (plainKey string, keyHash string, keyPrefix string, err error) {
	// Generate 32 random bytes
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", "", "", err
	}

	// Create the plain text key with a prefix
	plainKey = "sk_" + hex.EncodeToString(bytes)

	// Hash the key for storage
	hash := sha256.Sum256([]byte(plainKey))
	keyHash = hex.EncodeToString(hash[:])

	// Get prefix for display
	keyPrefix = plainKey[:11] // "sk_" + first 8 chars

	return plainKey, keyHash, keyPrefix, nil
}

// HashAPIKey hashes an API key for comparison
func HashAPIKey(key string) string {
	hash := sha256.Sum256([]byte(key))
	return hex.EncodeToString(hash[:])
}

// APIKeyRepository provides methods for API key operations
type APIKeyRepository struct {
	DB *gorm.DB
}

// NewAPIKeyRepository creates a new API key repository
func NewAPIKeyRepository(db *gorm.DB) *APIKeyRepository {
	return &APIKeyRepository{DB: db}
}

// Create adds a new API key
func (r *APIKeyRepository) Create(key *APIKey) error {
	return r.DB.Create(key).Error
}

// FindByHash retrieves an API key by its hash
func (r *APIKeyRepository) FindByHash(keyHash string) (*APIKey, error) {
	var key APIKey
	err := r.DB.Where("key_hash = ?", keyHash).First(&key).Error
	if err != nil {
		return nil, err
	}
	return &key, nil
}

// FindByUserID retrieves all API keys for a user
func (r *APIKeyRepository) FindByUserID(userID uint) ([]APIKey, error) {
	var keys []APIKey
	err := r.DB.Where("user_id = ? AND revoked_at IS NULL", userID).
		Order("created_at DESC").
		Find(&keys).Error
	return keys, err
}

// FindByID retrieves an API key by ID
func (r *APIKeyRepository) FindByID(id uint) (*APIKey, error) {
	var key APIKey
	err := r.DB.First(&key, id).Error
	if err != nil {
		return nil, err
	}
	return &key, nil
}

// Revoke revokes an API key
func (r *APIKeyRepository) Revoke(id uint) error {
	now := time.Now()
	return r.DB.Model(&APIKey{}).
		Where("id = ?", id).
		Update("revoked_at", &now).Error
}

// RevokeAllForUser revokes all API keys for a user
func (r *APIKeyRepository) RevokeAllForUser(userID uint) error {
	now := time.Now()
	return r.DB.Model(&APIKey{}).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Update("revoked_at", &now).Error
}

// UpdateLastUsed updates the last used timestamp
func (r *APIKeyRepository) UpdateLastUsed(id uint) error {
	now := time.Now()
	return r.DB.Model(&APIKey{}).
		Where("id = ?", id).
		Update("last_used_at", &now).Error
}

// CountActiveForUser returns the count of active API keys for a user
func (r *APIKeyRepository) CountActiveForUser(userID uint) (int64, error) {
	var count int64
	err := r.DB.Model(&APIKey{}).
		Where("user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", userID, time.Now()).
		Count(&count).Error
	return count, err
}

// DeleteExpired removes expired API keys older than the given duration
func (r *APIKeyRepository) DeleteExpired(olderThan time.Duration) error {
	cutoff := time.Now().Add(-olderThan)
	return r.DB.Where("expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)", cutoff, cutoff).
		Delete(&APIKey{}).Error
}
