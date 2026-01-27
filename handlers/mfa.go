package handlers

import (
	"encoding/base64"
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	"github.com/pquerna/otp/totp"
	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// MFAHandler handles MFA operations
type MFAHandler struct {
	DB           *gorm.DB
	MFARepo      *models.MFARepository
	UserRepo     *models.UserRepository
	AuditService *services.AuditService
	EmailService *services.EmailService
}

// NewMFAHandler creates a new MFA handler
func NewMFAHandler(db *gorm.DB, auditService *services.AuditService, emailService *services.EmailService) *MFAHandler {
	return &MFAHandler{
		DB:           db,
		MFARepo:      models.NewMFARepository(db),
		UserRepo:     models.NewUserRepository(db),
		AuditService: auditService,
		EmailService: emailService,
	}
}

// MFAVerifyForm represents MFA verification input
type MFAVerifyForm struct {
	Code string `form:"code" binding:"required,len=6"`
}

// MFADisableForm represents MFA disable input
type MFADisableForm struct {
	Password string `form:"password" binding:"required"`
	Code     string `form:"code" binding:"required,len=6"`
}

// ShowMFASetup renders the MFA setup page with QR code
func (h *MFAHandler) ShowMFASetup(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	// Check if MFA is already enabled
	existingMFA, _ := h.MFARepo.FindByUserID(userID)
	if existingMFA != nil && existingMFA.Enabled {
		c.Redirect(http.StatusSeeOther, "/profile?mfa=already_enabled")
		return
	}

	// Generate a new TOTP key
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "IAM Demo",
		AccountName: username,
	})
	if err != nil {
		log.Printf("Error generating TOTP key: %v", err)
		c.HTML(http.StatusInternalServerError, "mfa_setup.html", gin.H{
			"title": "MFA Setup - IAM Demo",
			"error": "Failed to generate MFA secret",
		})
		return
	}

	// Generate QR code
	qrCode, err := qrcode.Encode(key.URL(), qrcode.Medium, 256)
	if err != nil {
		log.Printf("Error generating QR code: %v", err)
		c.HTML(http.StatusInternalServerError, "mfa_setup.html", gin.H{
			"title": "MFA Setup - IAM Demo",
			"error": "Failed to generate QR code",
		})
		return
	}

	// Store or update the pending MFA setup
	if existingMFA != nil {
		existingMFA.Secret = key.Secret()
		existingMFA.Enabled = false
		existingMFA.VerifiedAt = nil
		h.MFARepo.Update(existingMFA)
	} else {
		mfa := &models.UserMFA{
			UserID:  userID,
			Secret:  key.Secret(),
			Enabled: false,
		}
		h.MFARepo.Create(mfa)
	}

	qrCodeBase64 := base64Encode(qrCode)

	c.HTML(http.StatusOK, "mfa_setup.html", gin.H{
		"title":       "MFA Setup - IAM Demo",
		"username":    username,
		"qrCode":      qrCodeBase64,
		"secret":      key.Secret(),
		"manualEntry": formatSecret(key.Secret()),
	})
}

// EnableMFA verifies the TOTP code and enables MFA
func (h *MFAHandler) EnableMFA(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	var form MFAVerifyForm
	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "mfa_setup.html", gin.H{
			"title": "MFA Setup - IAM Demo",
			"error": "Please enter a valid 6-digit code",
		})
		return
	}

	// Get pending MFA setup
	mfa, err := h.MFARepo.FindByUserID(userID)
	if err != nil {
		c.HTML(http.StatusBadRequest, "mfa_setup.html", gin.H{
			"title": "MFA Setup - IAM Demo",
			"error": "MFA setup not found. Please start again.",
		})
		return
	}

	// Verify the code
	valid := totp.Validate(form.Code, mfa.Secret)
	if !valid {
		c.HTML(http.StatusBadRequest, "mfa_setup.html", gin.H{
			"title": "MFA Setup - IAM Demo",
			"error": "Invalid code. Please try again.",
		})
		return
	}

	// Generate backup codes
	backupCodes, err := models.GenerateBackupCodes(10)
	if err != nil {
		log.Printf("Error generating backup codes: %v", err)
		c.HTML(http.StatusInternalServerError, "mfa_setup.html", gin.H{
			"title": "MFA Setup - IAM Demo",
			"error": "Failed to generate backup codes",
		})
		return
	}

	// Hash backup codes for storage
	hashedCodes := make([]string, len(backupCodes))
	for i, code := range backupCodes {
		hashed, _ := bcrypt.GenerateFromPassword([]byte(code), 10)
		hashedCodes[i] = string(hashed)
	}

	// Enable MFA
	mfa.BackupCodes = strings.Join(hashedCodes, ",")
	h.MFARepo.Enable(userID)
	h.MFARepo.UpdateBackupCodes(userID, mfa.BackupCodes)

	// Update user
	h.UserRepo.SetMFAEnabled(userID, true)

	h.AuditService.LogMFAEnabled(c, userID, username)

	// Send backup codes email if email is available
	user, _ := h.UserRepo.FindByID(userID)
	if user != nil && user.Email != "" {
		go h.EmailService.SendMFABackupCodesEmail(user.Email, backupCodes)
	}

	c.HTML(http.StatusOK, "mfa_setup.html", gin.H{
		"title":       "MFA Setup - IAM Demo",
		"username":    username,
		"success":     true,
		"backupCodes": backupCodes,
	})
}

// DisableMFA disables MFA for the user
func (h *MFAHandler) DisableMFA(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	var form MFADisableForm
	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Please provide password and MFA code",
		})
		return
	}

	// Verify password
	user, err := h.UserRepo.FindByID(userID)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(form.Password)); err != nil {
		c.HTML(http.StatusUnauthorized, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Incorrect password",
			"user":  user,
		})
		return
	}

	// Verify MFA code
	mfa, err := h.MFARepo.FindByUserID(userID)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/profile")
		return
	}

	valid := totp.Validate(form.Code, mfa.Secret)
	if !valid {
		c.HTML(http.StatusBadRequest, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Invalid MFA code",
			"user":  user,
		})
		return
	}

	// Disable MFA
	h.MFARepo.Disable(userID)
	h.UserRepo.SetMFAEnabled(userID, false)

	h.AuditService.LogMFADisabled(c, userID, username)

	c.Redirect(http.StatusSeeOther, "/profile?mfa=disabled")
}

// ShowMFAVerify renders the MFA verification page during login
func (h *MFAHandler) ShowMFAVerify(c *gin.Context) {
	c.HTML(http.StatusOK, "mfa_verify.html", gin.H{
		"title": "Verify MFA - IAM Demo",
	})
}

// VerifyMFA verifies the MFA code during login
func (h *MFAHandler) VerifyMFA(c *gin.Context) {
	// Get pending user ID from session/cookie
	pendingUserID, err := c.Cookie("mfa_pending")
	if err != nil || pendingUserID == "" {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}

	var form MFAVerifyForm
	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "mfa_verify.html", gin.H{
			"title": "Verify MFA - IAM Demo",
			"error": "Please enter a valid 6-digit code",
		})
		return
	}

	// Get user ID from cookie (stored as string)
	var userID uint
	if _, err := parseUint(pendingUserID, &userID); err != nil {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}

	// Get MFA settings
	mfa, err := h.MFARepo.FindByUserID(userID)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}

	// Verify the code
	valid := totp.Validate(form.Code, mfa.Secret)
	if !valid {
		// Check backup codes
		valid = h.verifyBackupCode(mfa, form.Code)
	}

	if !valid {
		user, _ := h.UserRepo.FindByID(userID)
		if user != nil {
			h.AuditService.LogMFAFailed(c, userID, user.Username)
		}
		c.HTML(http.StatusBadRequest, "mfa_verify.html", gin.H{
			"title": "Verify MFA - IAM Demo",
			"error": "Invalid code. Please try again.",
		})
		return
	}

	// Update last used
	h.MFARepo.UpdateLastUsed(userID)

	// Clear MFA pending cookie
	c.SetCookie("mfa_pending", "", -1, "/", "", false, true)

	// Set the MFA verified flag - this should trigger token generation
	c.Set("mfa_verified", true)
	c.Set("mfa_user_id", userID)

	c.Redirect(http.StatusSeeOther, "/dashboard")
}

func (h *MFAHandler) verifyBackupCode(mfa *models.UserMFA, code string) bool {
	if mfa.BackupCodes == "" {
		return false
	}

	codes := strings.Split(mfa.BackupCodes, ",")
	for i, hashedCode := range codes {
		if hashedCode == "" {
			continue
		}
		if err := bcrypt.CompareHashAndPassword([]byte(hashedCode), []byte(code)); err == nil {
			// Remove used code
			codes[i] = ""
			h.MFARepo.UpdateBackupCodes(mfa.UserID, strings.Join(codes, ","))
			return true
		}
	}
	return false
}

func base64Encode(data []byte) string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
}

func formatSecret(secret string) string {
	// Format secret in groups of 4 for easier manual entry
	var formatted strings.Builder
	for i, c := range secret {
		if i > 0 && i%4 == 0 {
			formatted.WriteRune(' ')
		}
		formatted.WriteRune(c)
	}
	return formatted.String()
}

func parseUint(s string, result *uint) (bool, error) {
	var val uint
	for _, c := range s {
		if c < '0' || c > '9' {
			return false, nil
		}
		val = val*10 + uint(c-'0')
	}
	*result = val
	return true, nil
}
