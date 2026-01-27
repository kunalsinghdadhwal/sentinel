package models

import (
	"time"

	"gorm.io/gorm"
)

// OAuthProvider represents an OAuth provider
type OAuthProvider string

const (
	OAuthProviderGoogle OAuthProvider = "google"
	OAuthProviderGitHub OAuthProvider = "github"
)

// OAuthAccount represents a linked OAuth account
type OAuthAccount struct {
	ID           uint          `gorm:"primaryKey" json:"id"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	UserID       uint          `gorm:"index;not null" json:"user_id"`
	Provider     OAuthProvider `gorm:"index;not null" json:"provider"`
	ProviderID   string        `gorm:"index;not null" json:"provider_id"`
	Email        string        `json:"email"`
	Name         string        `json:"name"`
	AvatarURL    string        `json:"avatar_url,omitempty"`
	AccessToken  string        `json:"-"` // Never expose
	RefreshToken string        `json:"-"` // Never expose
	ExpiresAt    *time.Time    `json:"expires_at,omitempty"`
	User         User          `gorm:"foreignKey:UserID" json:"-"`
}

// TableName specifies the table name for OAuthAccount
func (OAuthAccount) TableName() string {
	return "oauth_accounts"
}

// IsExpired checks if the OAuth token has expired
func (o *OAuthAccount) IsExpired() bool {
	if o.ExpiresAt == nil {
		return false
	}
	return time.Now().After(*o.ExpiresAt)
}

// OAuthAccountRepository provides methods for OAuth account operations
type OAuthAccountRepository struct {
	DB *gorm.DB
}

// NewOAuthAccountRepository creates a new OAuth account repository
func NewOAuthAccountRepository(db *gorm.DB) *OAuthAccountRepository {
	return &OAuthAccountRepository{DB: db}
}

// Create adds a new OAuth account link
func (r *OAuthAccountRepository) Create(account *OAuthAccount) error {
	return r.DB.Create(account).Error
}

// FindByProviderID finds an OAuth account by provider and provider ID
func (r *OAuthAccountRepository) FindByProviderID(provider OAuthProvider, providerID string) (*OAuthAccount, error) {
	var account OAuthAccount
	err := r.DB.Where("provider = ? AND provider_id = ?", provider, providerID).First(&account).Error
	if err != nil {
		return nil, err
	}
	return &account, nil
}

// FindByUserID retrieves all OAuth accounts for a user
func (r *OAuthAccountRepository) FindByUserID(userID uint) ([]OAuthAccount, error) {
	var accounts []OAuthAccount
	err := r.DB.Where("user_id = ?", userID).Find(&accounts).Error
	return accounts, err
}

// FindByUserAndProvider finds a specific OAuth account for a user
func (r *OAuthAccountRepository) FindByUserAndProvider(userID uint, provider OAuthProvider) (*OAuthAccount, error) {
	var account OAuthAccount
	err := r.DB.Where("user_id = ? AND provider = ?", userID, provider).First(&account).Error
	if err != nil {
		return nil, err
	}
	return &account, nil
}

// Update updates an OAuth account
func (r *OAuthAccountRepository) Update(account *OAuthAccount) error {
	return r.DB.Save(account).Error
}

// Delete removes an OAuth account link
func (r *OAuthAccountRepository) Delete(id uint) error {
	return r.DB.Delete(&OAuthAccount{}, id).Error
}

// DeleteByUserAndProvider removes an OAuth account link by user and provider
func (r *OAuthAccountRepository) DeleteByUserAndProvider(userID uint, provider OAuthProvider) error {
	return r.DB.Where("user_id = ? AND provider = ?", userID, provider).Delete(&OAuthAccount{}).Error
}

// CountByUserID returns the number of linked OAuth accounts for a user
func (r *OAuthAccountRepository) CountByUserID(userID uint) (int64, error) {
	var count int64
	err := r.DB.Model(&OAuthAccount{}).Where("user_id = ?", userID).Count(&count).Error
	return count, err
}

// UpdateTokens updates the OAuth tokens for an account
func (r *OAuthAccountRepository) UpdateTokens(id uint, accessToken, refreshToken string, expiresAt *time.Time) error {
	updates := map[string]interface{}{
		"access_token": accessToken,
	}
	if refreshToken != "" {
		updates["refresh_token"] = refreshToken
	}
	if expiresAt != nil {
		updates["expires_at"] = expiresAt
	}
	return r.DB.Model(&OAuthAccount{}).Where("id = ?", id).Updates(updates).Error
}
