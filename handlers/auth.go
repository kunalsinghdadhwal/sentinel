package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kunalsinghdadhwal/sentinel/middleware"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	"github.com/kunalsinghdadhwal/sentinel/utils"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// AuthHandler encapsulates authentication-related handlers
type AuthHandler struct {
	DB               *gorm.DB
	JWTSecret        []byte
	UserRepo         *models.UserRepository
	VerifyTokenRepo  *models.VerificationTokenRepository
	MFARepo          *models.MFARepository
	AuditService     *services.AuditService
	EmailService     *services.EmailService
	TokenService     *services.TokenService
	LoginRateLimiter *middleware.LoginRateLimiter
}

// NewAuthHandler creates a new authentication handler
func NewAuthHandler(db *gorm.DB, jwtSecret string, auditService *services.AuditService, emailService *services.EmailService, tokenService *services.TokenService, loginRateLimiter *middleware.LoginRateLimiter) *AuthHandler {
	return &AuthHandler{
		DB:               db,
		JWTSecret:        []byte(jwtSecret),
		UserRepo:         models.NewUserRepository(db),
		VerifyTokenRepo:  models.NewVerificationTokenRepository(db),
		MFARepo:          models.NewMFARepository(db),
		AuditService:     auditService,
		EmailService:     emailService,
		TokenService:     tokenService,
		LoginRateLimiter: loginRateLimiter,
	}
}

// RegisterForm represents the registration form data
type RegisterForm struct {
	Username string `form:"username" binding:"required,min=3,max=50"`
	Email    string `form:"email" binding:"omitempty,email"`
	Password string `form:"password" binding:"required,min=8"`
	Role     string `form:"role"`
}

// LoginForm represents the login form data
type LoginForm struct {
	Email    string `form:"email" binding:"required,email"`
	Password string `form:"password" binding:"required"`
}

// JWTClaims defines custom JWT claims for our tokens
type JWTClaims struct {
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// ShowRegisterPage renders the registration page
func (h *AuthHandler) ShowRegisterPage(c *gin.Context) {
	c.HTML(http.StatusOK, "register.html", gin.H{
		"title":                "Register - IAM Demo",
		"passwordRequirements": utils.DefaultPasswordPolicy().GetPasswordRequirements(),
	})
}

// ShowLoginPage renders the login page
func (h *AuthHandler) ShowLoginPage(c *gin.Context) {
	c.HTML(http.StatusOK, "login.html", gin.H{
		"title": "Login - IAM Demo",
	})
}

// Register handles user registration
func (h *AuthHandler) Register(c *gin.Context) {
	var form RegisterForm

	if err := c.ShouldBind(&form); err != nil {
		log.Printf("Registration validation error: %v", err)
		c.HTML(http.StatusBadRequest, "register.html", gin.H{
			"title": "Register - IAM Demo",
			"error": "Invalid input. Username must be 3-50 chars, password 8+ chars.",
		})
		return
	}

	// Validate password policy
	policy := utils.DefaultPasswordPolicy()
	if err := policy.ValidatePassword(form.Password); err != nil {
		c.HTML(http.StatusBadRequest, "register.html", gin.H{
			"title":                "Register - IAM Demo",
			"error":                err.Error(),
			"passwordRequirements": policy.GetPasswordRequirements(),
		})
		return
	}

	// Set default role
	role := "user"
	if form.Role == "admin" {
		role = "admin"
		log.Printf("Warning: Admin account creation requested for user: %s", form.Username)
	}

	// Hash the password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(form.Password), 12)
	if err != nil {
		log.Printf("Password hashing error: %v", err)
		c.HTML(http.StatusInternalServerError, "register.html", gin.H{
			"title": "Register - IAM Demo",
			"error": "Registration failed. Please try again.",
		})
		return
	}

	// Create new user
	user := &models.User{
		Username: form.Username,
		Email:    form.Email,
		Password: string(hashedPassword),
		Role:     role,
		IsActive: true,
	}

	if err := h.UserRepo.Create(user); err != nil {
		log.Printf("Database error during registration: %v", err)
		c.HTML(http.StatusConflict, "register.html", gin.H{
			"title": "Register - IAM Demo",
			"error": "Username or email already exists. Please choose another.",
		})
		return
	}

	h.AuditService.LogRegister(c, user.ID, user.Username)

	// Send verification email if email provided
	if form.Email != "" && h.EmailService.IsEnabled() {
		token, err := h.VerifyTokenRepo.CreateEmailVerificationToken(user.ID, 24*time.Hour)
		if err == nil {
			go h.EmailService.SendVerificationEmail(form.Email, token.Token)
		}
	}

	log.Printf("User registered successfully: %s (role: %s)", user.Username, user.Role)
	c.Redirect(http.StatusSeeOther, "/login?registered=true")
}

// Login handles user authentication
func (h *AuthHandler) Login(c *gin.Context) {
	var form LoginForm

	if err := c.ShouldBind(&form); err != nil {
		c.HTML(http.StatusBadRequest, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Please provide both email and password.",
		})
		return
	}

	// Check rate limiting
	key := c.ClientIP() + ":" + form.Email
	if locked, remaining := h.LoginRateLimiter.IsLocked(key); locked {
		h.AuditService.LogLoginFailed(c, form.Email, "rate_limited")
		c.HTML(http.StatusTooManyRequests, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": fmt.Sprintf("Too many failed attempts. Please try again in %d minutes.", int(remaining.Minutes())+1),
		})
		return
	}

	// Find user
	user, err := h.UserRepo.FindByEmail(form.Email)
	if err != nil {
		h.LoginRateLimiter.RecordFailure(key)
		h.AuditService.LogLoginFailed(c, form.Email, "user_not_found")
		c.HTML(http.StatusUnauthorized, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Invalid email or password.",
		})
		return
	}

	// Check if account is active
	if !user.IsActive {
		h.AuditService.LogLoginFailed(c, form.Email, "account_deactivated")
		c.HTML(http.StatusForbidden, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Your account has been deactivated. Please contact support.",
		})
		return
	}

	// Verify password
	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(form.Password)); err != nil {
		h.LoginRateLimiter.RecordFailure(key)
		h.AuditService.LogLoginFailed(c, form.Email, "invalid_password")
		c.HTML(http.StatusUnauthorized, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Invalid email or password.",
		})
		return
	}

	// Check if MFA is enabled
	if user.MFAEnabled {
		mfa, err := h.MFARepo.FindByUserID(user.ID)
		if err == nil && mfa.Enabled {
			// Set pending MFA cookie and redirect
			c.SetCookie("mfa_pending", fmt.Sprintf("%d", user.ID), 600, "/", "", false, true)
			htmxRedirect(c, "/mfa/verify")
			return
		}
	}

	// Success - clear rate limiter and create session
	h.LoginRateLimiter.RecordSuccess(key)
	h.createSession(c, user)
	h.AuditService.LogLogin(c, user.ID, user.Username)
	h.UserRepo.UpdateLastLogin(user.ID, c.ClientIP())

	htmxRedirect(c, "/dashboard")
}

// htmxRedirect handles redirects for both HTMX and regular requests
func htmxRedirect(c *gin.Context, url string) {
	if c.GetHeader("HX-Request") == "true" {
		c.Header("HX-Redirect", url)
		c.Status(http.StatusOK)
		return
	}
	c.Redirect(http.StatusSeeOther, url)
}

func (h *AuthHandler) createSession(c *gin.Context, user *models.User) {
	claims := JWTClaims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "iam-demo",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(h.JWTSecret)
	if err != nil {
		log.Printf("JWT signing error: %v", err)
		return
	}

	c.SetCookie("token", tokenString, 3600*24, "/", "", false, true)
}

// Logout handles user logout
func (h *AuthHandler) Logout(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	c.SetCookie("token", "", -1, "/", "", false, true)
	c.SetCookie("mfa_pending", "", -1, "/", "", false, true)

	if userID > 0 {
		h.AuditService.LogLogout(c, userID, username)
	}

	c.Redirect(http.StatusSeeOther, "/login?logout=true")
}

// ShowDashboard renders the protected dashboard
func (h *AuthHandler) ShowDashboard(c *gin.Context) {
	username := c.GetString("username")
	role := c.GetString("role")

	var users []models.User
	if role == "admin" {
		h.DB.Find(&users)
	}

	c.HTML(http.StatusOK, "dashboard.html", gin.H{
		"title":    "Dashboard - IAM Demo",
		"username": username,
		"role":     role,
		"isAdmin":  role == "admin",
		"users":    users,
	})
}

// GetUsers returns all users (admin only)
func (h *AuthHandler) GetUsers(c *gin.Context) {
	role := c.GetString("role")
	if role != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": "Access denied"})
		return
	}

	users, err := h.UserRepo.FindAll()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve users"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

// DeactivateUser deactivates a user account
func (h *AuthHandler) DeactivateUser(c *gin.Context) {
	adminID := c.GetUint("user_id")
	adminUsername := c.GetString("username")

	userIDStr := c.Param("id")
	userID, err := strconv.ParseUint(userIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	user, err := h.UserRepo.FindByID(uint(userID))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	if user.ID == adminID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Cannot deactivate your own account"})
		return
	}

	if err := h.UserRepo.Deactivate(uint(userID), adminID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to deactivate user"})
		return
	}

	h.AuditService.LogAccountDeactivate(c, uint(userID), user.Username, adminID)

	// Send notification email
	if user.Email != "" {
		go h.EmailService.SendAccountDeactivatedEmail(user.Email)
	}

	log.Printf("User %s deactivated by admin %s", user.Username, adminUsername)
	c.JSON(http.StatusOK, gin.H{"message": "User deactivated successfully"})
}

// ActivateUser activates a user account
func (h *AuthHandler) ActivateUser(c *gin.Context) {
	adminID := c.GetUint("user_id")
	adminUsername := c.GetString("username")

	userIDStr := c.Param("id")
	userID, err := strconv.ParseUint(userIDStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	user, err := h.UserRepo.FindByID(uint(userID))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	if err := h.UserRepo.Activate(uint(userID)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to activate user"})
		return
	}

	h.AuditService.LogAccountActivate(c, uint(userID), user.Username, adminID)

	log.Printf("User %s activated by admin %s", user.Username, adminUsername)
	c.JSON(http.StatusOK, gin.H{"message": "User activated successfully"})
}

// GetAuditLogs returns audit logs (admin only)
func (h *AuthHandler) GetAuditLogs(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "100")
	limit, _ := strconv.Atoi(limitStr)
	if limit > 1000 {
		limit = 1000
	}

	logs, err := h.AuditService.GetRecentLogs(limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve audit logs"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"audit_logs": logs})
}

// ShowForgotPassword renders the forgot password page
func (h *AuthHandler) ShowForgotPassword(c *gin.Context) {
	c.HTML(http.StatusOK, "forgot_password.html", gin.H{
		"title": "Forgot Password - IAM Demo",
	})
}

// ForgotPassword handles password reset request
func (h *AuthHandler) ForgotPassword(c *gin.Context) {
	email := c.PostForm("email")
	if email == "" {
		c.HTML(http.StatusBadRequest, "forgot_password.html", gin.H{
			"title": "Forgot Password - IAM Demo",
			"error": "Please enter your email address",
		})
		return
	}

	// Find user by email
	user, err := h.UserRepo.FindByEmail(email)
	if err != nil {
		// Don't reveal whether email exists
		c.HTML(http.StatusOK, "forgot_password.html", gin.H{
			"title":   "Forgot Password - IAM Demo",
			"success": "If an account with that email exists, we've sent a password reset link.",
		})
		return
	}

	// Create reset token
	token, err := h.VerifyTokenRepo.CreatePasswordResetToken(user.ID, time.Hour)
	if err != nil {
		log.Printf("Error creating password reset token: %v", err)
		c.HTML(http.StatusInternalServerError, "forgot_password.html", gin.H{
			"title": "Forgot Password - IAM Demo",
			"error": "Failed to process request. Please try again.",
		})
		return
	}

	// Send email
	if err := h.EmailService.SendPasswordResetEmail(email, token.Token); err != nil {
		log.Printf("Error sending password reset email: %v", err)
	}

	c.HTML(http.StatusOK, "forgot_password.html", gin.H{
		"title":   "Forgot Password - IAM Demo",
		"success": "If an account with that email exists, we've sent a password reset link.",
	})
}

// ShowResetPassword renders the reset password page
func (h *AuthHandler) ShowResetPassword(c *gin.Context) {
	token := c.Query("token")
	if token == "" {
		c.HTML(http.StatusBadRequest, "reset_password.html", gin.H{
			"title":   "Reset Password - IAM Demo",
			"invalid": true,
		})
		return
	}

	// Validate token
	vt, err := h.VerifyTokenRepo.FindByToken(token)
	if err != nil || !vt.IsValid() || vt.Type != models.TokenTypePasswordReset {
		c.HTML(http.StatusBadRequest, "reset_password.html", gin.H{
			"title":   "Reset Password - IAM Demo",
			"invalid": true,
		})
		return
	}

	c.HTML(http.StatusOK, "reset_password.html", gin.H{
		"title":                "Reset Password - IAM Demo",
		"token":                token,
		"passwordRequirements": utils.DefaultPasswordPolicy().GetPasswordRequirements(),
	})
}

// ResetPassword handles password reset
func (h *AuthHandler) ResetPassword(c *gin.Context) {
	token := c.PostForm("token")
	password := c.PostForm("password")
	confirmPassword := c.PostForm("confirm_password")

	if password != confirmPassword {
		c.HTML(http.StatusBadRequest, "reset_password.html", gin.H{
			"title":                "Reset Password - IAM Demo",
			"token":                token,
			"error":                "Passwords do not match",
			"passwordRequirements": utils.DefaultPasswordPolicy().GetPasswordRequirements(),
		})
		return
	}

	// Validate password policy
	policy := utils.DefaultPasswordPolicy()
	if err := policy.ValidatePassword(password); err != nil {
		c.HTML(http.StatusBadRequest, "reset_password.html", gin.H{
			"title":                "Reset Password - IAM Demo",
			"token":                token,
			"error":                err.Error(),
			"passwordRequirements": policy.GetPasswordRequirements(),
		})
		return
	}

	// Validate token
	vt, err := h.VerifyTokenRepo.FindByToken(token)
	if err != nil || !vt.IsValid() || vt.Type != models.TokenTypePasswordReset {
		c.HTML(http.StatusBadRequest, "reset_password.html", gin.H{
			"title":   "Reset Password - IAM Demo",
			"invalid": true,
		})
		return
	}

	// Hash new password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		c.HTML(http.StatusInternalServerError, "reset_password.html", gin.H{
			"title": "Reset Password - IAM Demo",
			"token": token,
			"error": "Failed to reset password. Please try again.",
		})
		return
	}

	// Update password
	if err := h.UserRepo.UpdatePassword(vt.UserID, string(hashedPassword)); err != nil {
		c.HTML(http.StatusInternalServerError, "reset_password.html", gin.H{
			"title": "Reset Password - IAM Demo",
			"token": token,
			"error": "Failed to reset password. Please try again.",
		})
		return
	}

	// Mark token as used
	h.VerifyTokenRepo.MarkAsUsed(token)

	// Get user for audit log
	user, _ := h.UserRepo.FindByID(vt.UserID)
	if user != nil {
		h.AuditService.LogPasswordReset(c, user.ID, user.Username)
	}

	c.HTML(http.StatusOK, "reset_password.html", gin.H{
		"title":   "Reset Password - IAM Demo",
		"success": true,
	})
}

// VerifyEmail handles email verification
func (h *AuthHandler) VerifyEmail(c *gin.Context) {
	token := c.Query("token")
	if token == "" {
		c.Redirect(http.StatusSeeOther, "/login?error=invalid_token")
		return
	}

	vt, err := h.VerifyTokenRepo.FindByToken(token)
	if err != nil || !vt.IsValid() || vt.Type != models.TokenTypeEmailVerification {
		c.Redirect(http.StatusSeeOther, "/login?error=invalid_token")
		return
	}

	// Verify email
	if err := h.UserRepo.VerifyEmail(vt.UserID); err != nil {
		c.Redirect(http.StatusSeeOther, "/login?error=verification_failed")
		return
	}

	// Mark token as used
	h.VerifyTokenRepo.MarkAsUsed(token)

	// Get user for audit log
	user, _ := h.UserRepo.FindByID(vt.UserID)
	if user != nil {
		h.AuditService.LogEmailVerified(c, user.ID, user.Username)
	}

	c.Redirect(http.StatusSeeOther, "/login?verified=true")
}

// ResendVerification resends verification email
func (h *AuthHandler) ResendVerification(c *gin.Context) {
	userID := c.GetUint("user_id")

	user, err := h.UserRepo.FindByID(userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	if user.EmailVerified {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Email already verified"})
		return
	}

	if user.Email == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No email address set"})
		return
	}

	// Create new verification token
	token, err := h.VerifyTokenRepo.CreateEmailVerificationToken(userID, 24*time.Hour)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create verification token"})
		return
	}

	// Send email
	if err := h.EmailService.SendVerificationEmail(user.Email, token.Token); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to send verification email"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Verification email sent"})
}

// RefreshToken handles token refresh
func (h *AuthHandler) RefreshToken(c *gin.Context) {
	refreshToken := c.PostForm("refresh_token")
	if refreshToken == "" {
		// Try to get from JSON body
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := c.ShouldBindJSON(&req); err == nil {
			refreshToken = req.RefreshToken
		}
	}

	if refreshToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Refresh token required"})
		return
	}

	accessToken, expiresAt, err := h.TokenService.RefreshAccessToken(refreshToken, h.DB)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token": accessToken,
		"expires_at":   expiresAt,
		"token_type":   "Bearer",
	})
}

// RevokeAllSessions revokes all refresh tokens for the user
func (h *AuthHandler) RevokeAllSessions(c *gin.Context) {
	userID := c.GetUint("user_id")
	username := c.GetString("username")

	if err := h.TokenService.RevokeAllUserTokens(userID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke sessions"})
		return
	}

	h.AuditService.LogSessionRevoked(c, userID, username, true)

	c.JSON(http.StatusOK, gin.H{"message": "All sessions revoked"})
}

// IntegrationSetup simulates a client tenant setup endpoint
func (h *AuthHandler) IntegrationSetup(c *gin.Context) {
	apiKey := c.GetHeader("X-API-Key")
	if apiKey != "demo-api-key-12345" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid API key",
		})
		return
	}

	username := c.GetString("username")

	c.JSON(http.StatusOK, gin.H{
		"message":        "Integration setup successful",
		"tenant_id":      "tenant-" + username,
		"webhook_url":    "https://api.iam-demo.com/webhooks/" + username,
		"scim_endpoint":  "https://api.iam-demo.com/scim/v2/" + username,
		"saml_entity_id": "iam-demo-" + username,
		"status":         "active",
	})
}
