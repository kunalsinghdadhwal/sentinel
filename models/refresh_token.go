package models

import (
	"time"

	"gorm.io/gorm"
)

// RefreshToken represents a long-lived token for obtaining new access tokens
type RefreshToken struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UserID    uint      `gorm:"index;not null" json:"user_id"`
	Token     string    `gorm:"uniqueIndex;not null" json:"-"`
	ExpiresAt time.Time `gorm:"not null" json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	IPAddress string    `json:"ip_address"`
	UserAgent string    `json:"user_agent"`
	User      User      `gorm:"foreignKey:UserID" json:"-"`
}

// TableName specifies the table name for RefreshToken
func (RefreshToken) TableName() string {
	return "refresh_tokens"
}

// IsExpired checks if the refresh token has expired
func (rt *RefreshToken) IsExpired() bool {
	return time.Now().After(rt.ExpiresAt)
}

// IsRevoked checks if the refresh token has been revoked
func (rt *RefreshToken) IsRevoked() bool {
	return rt.RevokedAt != nil
}

// IsValid checks if the refresh token is both not expired and not revoked
func (rt *RefreshToken) IsValid() bool {
	return !rt.IsExpired() && !rt.IsRevoked()
}

// RefreshTokenRepository provides methods for refresh token operations
type RefreshTokenRepository struct {
	DB *gorm.DB
}

// NewRefreshTokenRepository creates a new refresh token repository
func NewRefreshTokenRepository(db *gorm.DB) *RefreshTokenRepository {
	return &RefreshTokenRepository{DB: db}
}

// Create adds a new refresh token
func (r *RefreshTokenRepository) Create(token *RefreshToken) error {
	return r.DB.Create(token).Error
}

// FindByToken retrieves a refresh token by its token string
func (r *RefreshTokenRepository) FindByToken(token string) (*RefreshToken, error) {
	var rt RefreshToken
	err := r.DB.Where("token = ?", token).First(&rt).Error
	if err != nil {
		return nil, err
	}
	return &rt, nil
}

// FindByUserID retrieves all refresh tokens for a user
func (r *RefreshTokenRepository) FindByUserID(userID uint) ([]RefreshToken, error) {
	var tokens []RefreshToken
	err := r.DB.Where("user_id = ? AND revoked_at IS NULL", userID).Find(&tokens).Error
	return tokens, err
}

// Revoke marks a refresh token as revoked
func (r *RefreshTokenRepository) Revoke(token string) error {
	now := time.Now()
	return r.DB.Model(&RefreshToken{}).
		Where("token = ?", token).
		Update("revoked_at", &now).Error
}

// RevokeAllForUser revokes all refresh tokens for a user
func (r *RefreshTokenRepository) RevokeAllForUser(userID uint) error {
	now := time.Now()
	return r.DB.Model(&RefreshToken{}).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Update("revoked_at", &now).Error
}

// DeleteExpired removes expired refresh tokens from the database
func (r *RefreshTokenRepository) DeleteExpired() error {
	return r.DB.Where("expires_at < ?", time.Now()).Delete(&RefreshToken{}).Error
}

// CountActiveForUser returns the count of active refresh tokens for a user
func (r *RefreshTokenRepository) CountActiveForUser(userID uint) (int64, error) {
	var count int64
	err := r.DB.Model(&RefreshToken{}).
		Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", userID, time.Now()).
		Count(&count).Error
	return count, err
}
