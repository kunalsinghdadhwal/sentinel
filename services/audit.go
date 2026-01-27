package services

import (
	"encoding/json"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"log"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// AuditService handles audit logging operations
type AuditService struct {
	repo *models.AuditLogRepository
}

// NewAuditService creates a new audit service
func NewAuditService(db *gorm.DB) *AuditService {
	return &AuditService{
		repo: models.NewAuditLogRepository(db),
	}
}

// LogEvent creates an audit log entry from a Gin context
func (s *AuditService) LogEvent(c *gin.Context, action models.AuditLogAction, userID *uint, username string, success bool, details map[string]interface{}) {
	detailsJSON := ""
	if details != nil {
		if jsonBytes, err := json.Marshal(details); err == nil {
			detailsJSON = string(jsonBytes)
		}
	}

	auditLog := &models.AuditLog{
		UserID:    userID,
		Username:  username,
		Action:    action,
		IPAddress: c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
		Details:   detailsJSON,
		Success:   success,
	}

	if err := s.repo.Create(auditLog); err != nil {
		log.Printf("Failed to create audit log: %v", err)
	}
}

// LogLogin logs a successful login event
func (s *AuditService) LogLogin(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionLogin, &userID, username, true, nil)
}

// LogLoginFailed logs a failed login attempt
func (s *AuditService) LogLoginFailed(c *gin.Context, username string, reason string) {
	s.LogEvent(c, models.ActionLoginFailed, nil, username, false, map[string]interface{}{
		"reason": reason,
	})
}

// LogLogout logs a logout event
func (s *AuditService) LogLogout(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionLogout, &userID, username, true, nil)
}

// LogRegister logs a user registration
func (s *AuditService) LogRegister(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionRegister, &userID, username, true, nil)
}

// LogPasswordChange logs a password change
func (s *AuditService) LogPasswordChange(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionPasswordChange, &userID, username, true, nil)
}

// LogPasswordReset logs a password reset
func (s *AuditService) LogPasswordReset(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionPasswordReset, &userID, username, true, nil)
}

// LogMFAEnabled logs MFA being enabled
func (s *AuditService) LogMFAEnabled(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionMFAEnabled, &userID, username, true, nil)
}

// LogMFADisabled logs MFA being disabled
func (s *AuditService) LogMFADisabled(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionMFADisabled, &userID, username, true, nil)
}

// LogMFAFailed logs a failed MFA attempt
func (s *AuditService) LogMFAFailed(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionMFAFailed, &userID, username, false, nil)
}

// LogAccountDeactivate logs account deactivation
func (s *AuditService) LogAccountDeactivate(c *gin.Context, userID uint, username string, byUserID uint) {
	s.LogEvent(c, models.ActionAccountDeactivate, &userID, username, true, map[string]interface{}{
		"deactivated_by": byUserID,
	})
}

// LogAccountActivate logs account activation
func (s *AuditService) LogAccountActivate(c *gin.Context, userID uint, username string, byUserID uint) {
	s.LogEvent(c, models.ActionAccountActivate, &userID, username, true, map[string]interface{}{
		"activated_by": byUserID,
	})
}

// LogAPIKeyCreated logs API key creation
func (s *AuditService) LogAPIKeyCreated(c *gin.Context, userID uint, username string, keyName string) {
	s.LogEvent(c, models.ActionAPIKeyCreated, &userID, username, true, map[string]interface{}{
		"key_name": keyName,
	})
}

// LogAPIKeyRevoked logs API key revocation
func (s *AuditService) LogAPIKeyRevoked(c *gin.Context, userID uint, username string, keyID uint) {
	s.LogEvent(c, models.ActionAPIKeyRevoked, &userID, username, true, map[string]interface{}{
		"key_id": keyID,
	})
}

// LogProfileUpdate logs profile updates
func (s *AuditService) LogProfileUpdate(c *gin.Context, userID uint, username string, fields []string) {
	s.LogEvent(c, models.ActionProfileUpdate, &userID, username, true, map[string]interface{}{
		"updated_fields": fields,
	})
}

// LogEmailVerified logs email verification
func (s *AuditService) LogEmailVerified(c *gin.Context, userID uint, username string) {
	s.LogEvent(c, models.ActionEmailVerified, &userID, username, true, nil)
}

// LogOAuthLinked logs OAuth account linking
func (s *AuditService) LogOAuthLinked(c *gin.Context, userID uint, username string, provider string) {
	s.LogEvent(c, models.ActionOAuthLinked, &userID, username, true, map[string]interface{}{
		"provider": provider,
	})
}

// LogSessionRevoked logs session revocation
func (s *AuditService) LogSessionRevoked(c *gin.Context, userID uint, username string, revokedAll bool) {
	s.LogEvent(c, models.ActionSessionRevoked, &userID, username, true, map[string]interface{}{
		"revoked_all": revokedAll,
	})
}

// GetRecentLogs retrieves recent audit logs
func (s *AuditService) GetRecentLogs(limit int) ([]models.AuditLog, error) {
	return s.repo.FindRecent(limit)
}

// GetUserLogs retrieves audit logs for a specific user
func (s *AuditService) GetUserLogs(userID uint, limit int) ([]models.AuditLog, error) {
	return s.repo.FindByUserID(userID, limit)
}
