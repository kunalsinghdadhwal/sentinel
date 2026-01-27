package handlers

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	"github.com/kunalsinghdadhwal/sentinel/utils"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// ProfileHandler handles user profile operations
type ProfileHandler struct {
	DB           *gorm.DB
	UserRepo     *models.UserRepository
	AuditService *services.AuditService
}

// NewProfileHandler creates a new profile handler
func NewProfileHandler(db *gorm.DB, auditService *services.AuditService) *ProfileHandler {
	return &ProfileHandler{
		DB:           db,
		UserRepo:     models.NewUserRepository(db),
		AuditService: auditService,
	}
}

// ProfileUpdateForm represents profile update data
type ProfileUpdateForm struct {
	Email string `form:"email" binding:"omitempty,email"`
}

// PasswordChangeForm represents password change data
type PasswordChangeForm struct {
	CurrentPassword string `form:"current_password" binding:"required"`
	NewPassword     string `form:"new_password" binding:"required,min=8"`
	ConfirmPassword string `form:"confirm_password" binding:"required"`
}

// ShowProfile renders the user profile page
func (h *ProfileHandler) ShowProfile(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")
	role := c.GetString("role")

	user, err := h.UserRepo.FindByID(userID)
	if err != nil {
		log.Printf("Error fetching user profile: %v", err)
		c.Redirect(http.StatusSeeOther, "/dashboard")
		return
	}

	// Get OAuth accounts
	oauthRepo := models.NewOAuthAccountRepository(h.DB)
	oauthAccounts, _ := oauthRepo.FindByUserID(userID)

	// Get API key count
	apiKeyRepo := models.NewAPIKeyRepository(h.DB)
	apiKeyCount, _ := apiKeyRepo.CountActiveForUser(userID)

	// Get active sessions count
	refreshRepo := models.NewRefreshTokenRepository(h.DB)
	sessionCount, _ := refreshRepo.CountActiveForUser(userID)

	c.HTML(http.StatusOK, "profile.html", gin.H{
		"title":            "Profile - IAM Demo",
		"username":         username,
		"role":             role,
		"isAdmin":          role == "admin",
		"user":             user,
		"oauthAccounts":    oauthAccounts,
		"apiKeyCount":      apiKeyCount,
		"sessionCount":     sessionCount,
		"passwordRequirements": utils.DefaultPasswordPolicy().GetPasswordRequirements(),
	})
}

// UpdateProfile handles profile updates
func (h *ProfileHandler) UpdateProfile(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	var form ProfileUpdateForm
	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Invalid input",
		})
		return
	}

	user, err := h.UserRepo.FindByID(userID)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}

	updatedFields := []string{}

	// Update email if changed
	if form.Email != "" && form.Email != user.Email {
		// Check if email is already taken
		if existingUser, _ := h.UserRepo.FindByEmail(form.Email); existingUser != nil && existingUser.ID != userID {
			c.HTML(http.StatusConflict, "profile.html", gin.H{
				"title": "Profile - IAM Demo",
				"error": "Email is already in use",
				"user":  user,
			})
			return
		}

		if err := h.UserRepo.UpdateEmail(userID, form.Email); err != nil {
			log.Printf("Error updating email: %v", err)
			c.HTML(http.StatusInternalServerError, "profile.html", gin.H{
				"title": "Profile - IAM Demo",
				"error": "Failed to update email",
				"user":  user,
			})
			return
		}
		updatedFields = append(updatedFields, "email")
	}

	if len(updatedFields) > 0 {
		h.AuditService.LogProfileUpdate(c, userID, username, updatedFields)
	}

	c.Redirect(http.StatusSeeOther, "/profile?updated=true")
}

// ChangePassword handles password changes
func (h *ProfileHandler) ChangePassword(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	var form PasswordChangeForm
	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Please fill in all password fields",
		})
		return
	}

	// Validate new password matches confirmation
	if form.NewPassword != form.ConfirmPassword {
		c.HTML(http.StatusBadRequest, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "New passwords do not match",
		})
		return
	}

	// Validate password policy
	policy := utils.DefaultPasswordPolicy()
	if err := policy.ValidatePassword(form.NewPassword); err != nil {
		c.HTML(http.StatusBadRequest, "profile.html", gin.H{
			"title":                "Profile - IAM Demo",
			"error":                err.Error(),
			"passwordRequirements": policy.GetPasswordRequirements(),
		})
		return
	}

	// Get user and verify current password
	user, err := h.UserRepo.FindByID(userID)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/login")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(form.CurrentPassword)); err != nil {
		c.HTML(http.StatusUnauthorized, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Current password is incorrect",
			"user":  user,
		})
		return
	}

	// Hash new password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(form.NewPassword), 12)
	if err != nil {
		log.Printf("Error hashing password: %v", err)
		c.HTML(http.StatusInternalServerError, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Failed to update password",
			"user":  user,
		})
		return
	}

	// Update password
	if err := h.UserRepo.UpdatePassword(userID, string(hashedPassword)); err != nil {
		log.Printf("Error updating password: %v", err)
		c.HTML(http.StatusInternalServerError, "profile.html", gin.H{
			"title": "Profile - IAM Demo",
			"error": "Failed to update password",
			"user":  user,
		})
		return
	}

	h.AuditService.LogPasswordChange(c, userID, username)

	c.Redirect(http.StatusSeeOther, "/profile?password_changed=true")
}
