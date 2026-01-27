package models

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"gorm.io/gorm"
)

// TokenType represents the type of verification token
type TokenType string

const (
	TokenTypeEmailVerification TokenType = "email_verification"
	TokenTypePasswordReset     TokenType = "password_reset"
)

// VerificationToken represents a token for email verification or password reset
type VerificationToken struct {
	ID        uint       `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time  `json:"created_at"`
	UserID    uint       `gorm:"index;not null" json:"user_id"`
	Token     string     `gorm:"uniqueIndex;not null" json:"-"`
	Type      TokenType  `gorm:"not null" json:"type"`
	ExpiresAt time.Time  `gorm:"not null" json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	User      User       `gorm:"foreignKey:UserID" json:"-"`
}

// TableName specifies the table name for VerificationToken
func (VerificationToken) TableName() string {
	return "verification_tokens"
}

// IsExpired checks if the token has expired
func (vt *VerificationToken) IsExpired() bool {
	return time.Now().After(vt.ExpiresAt)
}

// IsUsed checks if the token has been used
func (vt *VerificationToken) IsUsed() bool {
	return vt.UsedAt != nil
}

// IsValid checks if the token is valid (not expired and not used)
func (vt *VerificationToken) IsValid() bool {
	return !vt.IsExpired() && !vt.IsUsed()
}

// GenerateToken creates a secure random token
func GenerateToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

// VerificationTokenRepository provides methods for verification token operations
type VerificationTokenRepository struct {
	DB *gorm.DB
}

// NewVerificationTokenRepository creates a new verification token repository
func NewVerificationTokenRepository(db *gorm.DB) *VerificationTokenRepository {
	return &VerificationTokenRepository{DB: db}
}

// Create adds a new verification token
func (r *VerificationTokenRepository) Create(token *VerificationToken) error {
	return r.DB.Create(token).Error
}

// FindByToken retrieves a verification token by its token string
func (r *VerificationTokenRepository) FindByToken(token string) (*VerificationToken, error) {
	var vt VerificationToken
	err := r.DB.Where("token = ?", token).First(&vt).Error
	if err != nil {
		return nil, err
	}
	return &vt, nil
}

// FindValidByUserAndType finds a valid token for a user and type
func (r *VerificationTokenRepository) FindValidByUserAndType(userID uint, tokenType TokenType) (*VerificationToken, error) {
	var vt VerificationToken
	err := r.DB.Where("user_id = ? AND type = ? AND used_at IS NULL AND expires_at > ?",
		userID, tokenType, time.Now()).
		Order("created_at DESC").
		First(&vt).Error
	if err != nil {
		return nil, err
	}
	return &vt, nil
}

// MarkAsUsed marks a token as used
func (r *VerificationTokenRepository) MarkAsUsed(token string) error {
	now := time.Now()
	return r.DB.Model(&VerificationToken{}).
		Where("token = ?", token).
		Update("used_at", &now).Error
}

// DeleteExpired removes expired tokens
func (r *VerificationTokenRepository) DeleteExpired() error {
	return r.DB.Where("expires_at < ?", time.Now()).Delete(&VerificationToken{}).Error
}

// InvalidateAllForUser invalidates all tokens of a type for a user
func (r *VerificationTokenRepository) InvalidateAllForUser(userID uint, tokenType TokenType) error {
	now := time.Now()
	return r.DB.Model(&VerificationToken{}).
		Where("user_id = ? AND type = ? AND used_at IS NULL", userID, tokenType).
		Update("used_at", &now).Error
}

// CreateEmailVerificationToken creates a new email verification token
func (r *VerificationTokenRepository) CreateEmailVerificationToken(userID uint, expiry time.Duration) (*VerificationToken, error) {
	token, err := GenerateToken()
	if err != nil {
		return nil, err
	}

	vt := &VerificationToken{
		UserID:    userID,
		Token:     token,
		Type:      TokenTypeEmailVerification,
		ExpiresAt: time.Now().Add(expiry),
	}

	if err := r.Create(vt); err != nil {
		return nil, err
	}

	return vt, nil
}

// CreatePasswordResetToken creates a new password reset token
func (r *VerificationTokenRepository) CreatePasswordResetToken(userID uint, expiry time.Duration) (*VerificationToken, error) {
	// Invalidate existing password reset tokens
	r.InvalidateAllForUser(userID, TokenTypePasswordReset)

	token, err := GenerateToken()
	if err != nil {
		return nil, err
	}

	vt := &VerificationToken{
		UserID:    userID,
		Token:     token,
		Type:      TokenTypePasswordReset,
		ExpiresAt: time.Now().Add(expiry),
	}

	if err := r.Create(vt); err != nil {
		return nil, err
	}

	return vt, nil
}
