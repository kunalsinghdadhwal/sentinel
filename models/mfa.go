package models

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"gorm.io/gorm"
)

// UserMFA represents MFA settings for a user
type UserMFA struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	UserID      uint       `gorm:"uniqueIndex;not null" json:"user_id"`
	Secret      string     `gorm:"not null" json:"-"` // TOTP secret, never exposed
	BackupCodes string     `gorm:"type:text" json:"-"` // Comma-separated hashed backup codes
	Enabled     bool       `gorm:"default:false" json:"enabled"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	User        User       `gorm:"foreignKey:UserID" json:"-"`
}

// TableName specifies the table name for UserMFA
func (UserMFA) TableName() string {
	return "user_mfas"
}

// IsVerified checks if MFA has been verified
func (m *UserMFA) IsVerified() bool {
	return m.VerifiedAt != nil
}

// GenerateBackupCodes generates a set of backup codes
func GenerateBackupCodes(count int) ([]string, error) {
	codes := make([]string, count)
	for i := 0; i < count; i++ {
		bytes := make([]byte, 4)
		if _, err := rand.Read(bytes); err != nil {
			return nil, err
		}
		codes[i] = hex.EncodeToString(bytes)
	}
	return codes, nil
}

// MFARepository provides methods for MFA operations
type MFARepository struct {
	DB *gorm.DB
}

// NewMFARepository creates a new MFA repository
func NewMFARepository(db *gorm.DB) *MFARepository {
	return &MFARepository{DB: db}
}

// Create adds a new MFA record
func (r *MFARepository) Create(mfa *UserMFA) error {
	return r.DB.Create(mfa).Error
}

// FindByUserID retrieves MFA settings for a user
func (r *MFARepository) FindByUserID(userID uint) (*UserMFA, error) {
	var mfa UserMFA
	err := r.DB.Where("user_id = ?", userID).First(&mfa).Error
	if err != nil {
		return nil, err
	}
	return &mfa, nil
}

// Update updates MFA settings
func (r *MFARepository) Update(mfa *UserMFA) error {
	return r.DB.Save(mfa).Error
}

// Delete removes MFA settings for a user
func (r *MFARepository) Delete(userID uint) error {
	return r.DB.Where("user_id = ?", userID).Delete(&UserMFA{}).Error
}

// Enable enables MFA for a user
func (r *MFARepository) Enable(userID uint) error {
	now := time.Now()
	return r.DB.Model(&UserMFA{}).
		Where("user_id = ?", userID).
		Updates(map[string]interface{}{
			"enabled":     true,
			"verified_at": &now,
		}).Error
}

// Disable disables MFA for a user
func (r *MFARepository) Disable(userID uint) error {
	return r.DB.Model(&UserMFA{}).
		Where("user_id = ?", userID).
		Updates(map[string]interface{}{
			"enabled":     false,
			"verified_at": nil,
		}).Error
}

// UpdateLastUsed updates the last used timestamp
func (r *MFARepository) UpdateLastUsed(userID uint) error {
	now := time.Now()
	return r.DB.Model(&UserMFA{}).
		Where("user_id = ?", userID).
		Update("last_used_at", &now).Error
}

// UpdateBackupCodes updates the backup codes
func (r *MFARepository) UpdateBackupCodes(userID uint, codes string) error {
	return r.DB.Model(&UserMFA{}).
		Where("user_id = ?", userID).
		Update("backup_codes", codes).Error
}

// MFAPendingVerification stores temporary MFA setup data during verification
type MFAPendingVerification struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UserID    uint      `gorm:"uniqueIndex;not null" json:"user_id"`
	Secret    string    `gorm:"not null" json:"-"`
	ExpiresAt time.Time `gorm:"not null" json:"expires_at"`
}

// TableName specifies the table name for MFAPendingVerification
func (MFAPendingVerification) TableName() string {
	return "mfa_pending_verifications"
}

// IsExpired checks if the pending verification has expired
func (p *MFAPendingVerification) IsExpired() bool {
	return time.Now().After(p.ExpiresAt)
}
