package models

import (
	"time"

	"gorm.io/gorm"
)

// AuditLogAction represents the type of action being logged
type AuditLogAction string

const (
	ActionLogin             AuditLogAction = "login"
	ActionLoginFailed       AuditLogAction = "login_failed"
	ActionLogout            AuditLogAction = "logout"
	ActionRegister          AuditLogAction = "register"
	ActionPasswordChange    AuditLogAction = "password_change"
	ActionPasswordReset     AuditLogAction = "password_reset"
	ActionEmailVerified     AuditLogAction = "email_verified"
	ActionMFAEnabled        AuditLogAction = "mfa_enabled"
	ActionMFADisabled       AuditLogAction = "mfa_disabled"
	ActionMFAFailed         AuditLogAction = "mfa_failed"
	ActionAccountDeactivate AuditLogAction = "account_deactivate"
	ActionAccountActivate   AuditLogAction = "account_activate"
	ActionAPIKeyCreated     AuditLogAction = "api_key_created"
	ActionAPIKeyRevoked     AuditLogAction = "api_key_revoked"
	ActionProfileUpdate     AuditLogAction = "profile_update"
	ActionOAuthLinked       AuditLogAction = "oauth_linked"
	ActionSessionRevoked    AuditLogAction = "session_revoked"
)

// AuditLog represents an audit trail entry for security events
type AuditLog struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UserID    *uint          `gorm:"index" json:"user_id,omitempty"`
	Username  string         `gorm:"index" json:"username"`
	Action    AuditLogAction `gorm:"index;not null" json:"action"`
	IPAddress string         `json:"ip_address"`
	UserAgent string         `json:"user_agent"`
	Details   string         `gorm:"type:text" json:"details,omitempty"`
	Success   bool           `gorm:"default:true" json:"success"`
}

// TableName specifies the table name for AuditLog
func (AuditLog) TableName() string {
	return "audit_logs"
}

// AuditLogRepository provides methods for audit log operations
type AuditLogRepository struct {
	DB *gorm.DB
}

// NewAuditLogRepository creates a new audit log repository
func NewAuditLogRepository(db *gorm.DB) *AuditLogRepository {
	return &AuditLogRepository{DB: db}
}

// Create adds a new audit log entry
func (r *AuditLogRepository) Create(log *AuditLog) error {
	return r.DB.Create(log).Error
}

// FindByUserID retrieves audit logs for a specific user
func (r *AuditLogRepository) FindByUserID(userID uint, limit int) ([]AuditLog, error) {
	var logs []AuditLog
	err := r.DB.Where("user_id = ?", userID).
		Order("created_at DESC").
		Limit(limit).
		Find(&logs).Error
	return logs, err
}

// FindByAction retrieves audit logs by action type
func (r *AuditLogRepository) FindByAction(action AuditLogAction, limit int) ([]AuditLog, error) {
	var logs []AuditLog
	err := r.DB.Where("action = ?", action).
		Order("created_at DESC").
		Limit(limit).
		Find(&logs).Error
	return logs, err
}

// FindRecent retrieves the most recent audit logs
func (r *AuditLogRepository) FindRecent(limit int) ([]AuditLog, error) {
	var logs []AuditLog
	err := r.DB.Order("created_at DESC").Limit(limit).Find(&logs).Error
	return logs, err
}

// FindByDateRange retrieves audit logs within a date range
func (r *AuditLogRepository) FindByDateRange(start, end time.Time, limit int) ([]AuditLog, error) {
	var logs []AuditLog
	err := r.DB.Where("created_at BETWEEN ? AND ?", start, end).
		Order("created_at DESC").
		Limit(limit).
		Find(&logs).Error
	return logs, err
}
