package handlers

import (
	"github.com/kunalsinghdadhwal/sentinel/models"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// AuthHandler encapsulates authentication-related handlers
// This demonstrates separation of concerns and dependency injection
type AuthHandler struct {
	DB        *gorm.DB
	JWTSecret []byte
}

// NewAuthHandler creates a new authentication handler
func NewAuthHandler(db *gorm.DB, jwtSecret string) *AuthHandler {
	return &AuthHandler{
		DB:        db,
		JWTSecret: []byte(jwtSecret),
	}
}

// RegisterForm represents the registration form data
type RegisterForm struct {
	Username string `form:"username" binding:"required,min=3,max=50"`
	Password string `form:"password" binding:"required,min=6"`
	Role     string `form:"role"`
}

// LoginForm represents the login form data
type LoginForm struct {
	Username string `form:"username" binding:"required"`
	Password string `form:"password" binding:"required"`
}

// JWTClaims defines custom JWT claims for our tokens
// This includes user identity (username) and authorization (role)
type JWTClaims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// ShowRegisterPage renders the registration page
func (h *AuthHandler) ShowRegisterPage(c *gin.Context) {
	c.HTML(http.StatusOK, "register.html", gin.H{
		"title": "Register - IAM Demo",
	})
}

// ShowLoginPage renders the login page
func (h *AuthHandler) ShowLoginPage(c *gin.Context) {
	c.HTML(http.StatusOK, "login.html", gin.H{
		"title": "Login - IAM Demo",
	})
}

// Register handles user registration
// Security considerations:
// - Password hashing with bcrypt (industry standard, adaptive cost)
// - Username uniqueness enforced at DB level
// - Input validation through Gin bindings
func (h *AuthHandler) Register(c *gin.Context) {
	var form RegisterForm
	
	// Bind and validate form data
	if err := c.ShouldBind(&form); err != nil {
		log.Printf("Registration validation error: %v", err)
		c.HTML(http.StatusBadRequest, "register.html", gin.H{
			"title": "Register - IAM Demo",
			"error": "Invalid input. Username must be 3-50 chars, password 6+ chars.",
		})
		return
	}

	// Set default role to "user" for security (prevent privilege escalation)
	// In production, only admins should be able to create admin accounts
	role := "user"
	if form.Role == "admin" {
		// For demo purposes, we allow setting admin via form
		// In production, this would be restricted or require approval
		role = "admin"
		log.Printf("Warning: Admin account creation requested for user: %s", form.Username)
	}

	// Hash the password using bcrypt
	// Cost factor 12 provides good security/performance balance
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
	user := models.User{
		Username: form.Username,
		Password: string(hashedPassword),
		Role:     role,
	}

	// Save to database
	if err := h.DB.Create(&user).Error; err != nil {
		log.Printf("Database error during registration: %v", err)
		c.HTML(http.StatusConflict, "register.html", gin.H{
			"title": "Register - IAM Demo",
			"error": "Username already exists. Please choose another.",
		})
		return
	}

	log.Printf("User registered successfully: %s (role: %s)", user.Username, user.Role)
	
	// Redirect to login after successful registration
	c.Redirect(http.StatusSeeOther, "/login?registered=true")
}

// Login handles user authentication
// Implements secure authentication flow:
// - Credential validation against hashed passwords
// - JWT token generation for stateless sessions
// - Secure cookie storage with HttpOnly flag
func (h *AuthHandler) Login(c *gin.Context) {
	var form LoginForm
	
	// Bind and validate form data
	if err := c.ShouldBind(&form); err != nil {
		log.Printf("Login validation error: %v", err)
		c.HTML(http.StatusBadRequest, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Please provide both username and password.",
		})
		return
	}

	// Find user by username
	var user models.User
	if err := h.DB.Where("username = ?", form.Username).First(&user).Error; err != nil {
		log.Printf("Login attempt for non-existent user: %s", form.Username)
		// Generic error message to prevent username enumeration
		c.HTML(http.StatusUnauthorized, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Invalid username or password.",
		})
		return
	}

	// Compare password with hashed password
	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(form.Password)); err != nil {
		log.Printf("Failed login attempt for user: %s", form.Username)
		c.HTML(http.StatusUnauthorized, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Invalid username or password.",
		})
		return
	}

	// Generate JWT token
	// Token contains user identity and role for authorization decisions
	claims := JWTClaims{
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)), // 24-hour session
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "iam-demo",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(h.JWTSecret)
	if err != nil {
		log.Printf("JWT signing error: %v", err)
		c.HTML(http.StatusInternalServerError, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Authentication failed. Please try again.",
		})
		return
	}

	// Set JWT as HttpOnly cookie for security
	// HttpOnly prevents JavaScript access (XSS protection)
	// Secure flag should be true in production (HTTPS only)
	c.SetCookie(
		"token",           // name
		tokenString,       // value
		3600*24,          // max age (24 hours)
		"/",              // path
		"",               // domain
		false,            // secure (set true in production with HTTPS)
		true,             // httpOnly
	)

	log.Printf("User logged in successfully: %s (role: %s)", user.Username, user.Role)
	
	// Redirect to dashboard
	c.Redirect(http.StatusSeeOther, "/dashboard")
}

// Logout handles user logout
func (h *AuthHandler) Logout(c *gin.Context) {
	// Clear the token cookie
	c.SetCookie(
		"token",
		"",
		-1,    // expire immediately
		"/",
		"",
		false,
		true,
	)
	
	log.Printf("User logged out: %s", c.GetString("username"))
	c.Redirect(http.StatusSeeOther, "/login?logout=true")
}

// ShowDashboard renders the protected dashboard
// Access is controlled by JWT middleware
func (h *AuthHandler) ShowDashboard(c *gin.Context) {
	// Retrieve user info from context (set by auth middleware)
	username := c.GetString("username")
	role := c.GetString("role")
	
	// For admin users, fetch all users to display
	var users []models.User
	if role == "admin" {
		if err := h.DB.Find(&users).Error; err != nil {
			log.Printf("Error fetching users for admin dashboard: %v", err)
		}
	}

	c.HTML(http.StatusOK, "dashboard.html", gin.H{
		"title":    "Dashboard - IAM Demo",
		"username": username,
		"role":     role,
		"isAdmin":  role == "admin",
		"users":    users,
	})
}

// GetUsers is an admin-only API endpoint to retrieve all users
// Demonstrates role-based access control for sensitive operations
func (h *AuthHandler) GetUsers(c *gin.Context) {
	// Check if user is admin (additional check beyond middleware)
	role := c.GetString("role")
	if role != "admin" {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "Access denied. Admin privileges required.",
		})
		return
	}

	var users []models.User
	if err := h.DB.Find(&users).Error; err != nil {
		log.Printf("Error fetching users: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to retrieve users.",
		})
		return
	}

	// Return users without password field (excluded by json:"-" tag)
	c.JSON(http.StatusOK, gin.H{
		"users": users,
	})
}

// IntegrationSetup simulates a client tenant setup endpoint
// This demonstrates IAM integration concepts relevant to enterprise identity platforms
func (h *AuthHandler) IntegrationSetup(c *gin.Context) {
	// In a real system, this would:
	// - Create isolated tenant spaces
	// - Generate API keys or OAuth credentials
	// - Configure SSO/SAML integrations
	// - Set up directory sync (SCIM)
	
	apiKey := c.GetHeader("X-API-Key")
	if apiKey != "demo-api-key-12345" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid API key. Integration setup requires valid credentials.",
		})
		return
	}

	username := c.GetString("username")
	
	// Mock integration setup response
	c.JSON(http.StatusOK, gin.H{
		"message":        "Integration setup successful",
		"tenant_id":      "tenant-" + username,
		"webhook_url":    "https://api.iam-demo.com/webhooks/" + username,
		"scim_endpoint":  "https://api.iam-demo.com/scim/v2/" + username,
		"saml_entity_id": "iam-demo-" + username,
		"status":         "active",
	})
	
	log.Printf("Integration setup completed for user: %s", username)
}
