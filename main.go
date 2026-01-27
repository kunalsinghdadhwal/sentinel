package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kunalsinghdadhwal/sentinel/config"
	"github.com/kunalsinghdadhwal/sentinel/handlers"
	"github.com/kunalsinghdadhwal/sentinel/middleware"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	openapiui "github.com/PeterTakahashi/gin-openapi/openapiui"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// @title Sentinel IAM API
// @version 1.0
// @description Identity & Access Management API with authentication, authorization, MFA, OAuth, and API key management.
// @termsOfService http://swagger.io/terms/

// @contact.name API Support
// @contact.email support@sentinel.local

// @license.name MIT
// @license.url https://opensource.org/licenses/MIT

// @host localhost:8080
// @BasePath /
// @schemes http https

// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description JWT Bearer token authentication

// @securityDefinitions.apikey ApiKeyAuth
// @in header
// @name X-API-Key
// @description API Key authentication

// Configuration - loaded from environment variables
var (
	JWTSecret  = getEnv("JWT_SECRET", "your-secret-key-change-this-in-production-use-env-var")
	ServerPort = getEnv("SERVER_PORT", "8080")
	DBFile     = getEnv("DB_FILE", "users.db")
	BaseURL    = getEnv("APP_BASE_URL", "http://localhost:8080")
)

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func main() {
	// Initialize logger
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("Starting Sentinel IAM Demo Application...")

	// Initialize database
	db, err := initDatabase()
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	log.Println("Database initialized successfully")

	// Initialize services
	auditService := services.NewAuditService(db)
	emailService := services.NewEmailService()
	tokenService := services.NewTokenService(db, JWTSecret, 15*time.Minute, 7*24*time.Hour)

	// Initialize OAuth config
	oauthConfig := config.NewOAuthConfig(BaseURL)

	// Initialize rate limiters
	globalRateLimiter := middleware.NewRateLimiter(100, time.Minute)   // 100 req/min
	loginRateLimiter := middleware.NewLoginRateLimiter(5, 15*time.Minute) // 5 failures = 15 min lockout

	// Initialize Gin router
	if os.Getenv("GIN_MODE") == "release" {
		gin.SetMode(gin.ReleaseMode)
	}
	router := gin.Default()

	// Load HTML templates
	router.LoadHTMLGlob("templates/*")
	log.Println("HTML templates loaded")

	// Initialize handlers
	authHandler := handlers.NewAuthHandler(db, JWTSecret, auditService, emailService, tokenService, loginRateLimiter)
	profileHandler := handlers.NewProfileHandler(db, auditService)
	mfaHandler := handlers.NewMFAHandler(db, auditService, emailService)
	oauthHandler := handlers.NewOAuthHandler(db, oauthConfig, JWTSecret, auditService)
	apiKeyHandler := handlers.NewAPIKeyHandler(db, auditService)

	// Set up routes
	setupRoutes(router, db, authHandler, profileHandler, mfaHandler, oauthHandler, apiKeyHandler, globalRateLimiter, tokenService, auditService)

	// Print startup information
	printStartupInfo(oauthConfig, emailService)

	// Start server
	log.Printf("Server starting on http://localhost:%s", ServerPort)
	if err := router.Run(":" + ServerPort); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

// initDatabase initializes the SQLite database and runs migrations
func initDatabase() (*gorm.DB, error) {
	gormLogger := logger.Default.LogMode(logger.Info)

	db, err := gorm.Open(sqlite.Open(DBFile), &gorm.Config{
		Logger: gormLogger,
	})
	if err != nil {
		return nil, err
	}

	// Auto-migrate all models
	if err := db.AutoMigrate(
		&models.User{},
		&models.AuditLog{},
		&models.RefreshToken{},
		&models.VerificationToken{},
		&models.UserMFA{},
		&models.MFAPendingVerification{},
		&models.OAuthAccount{},
		&models.APIKey{},
	); err != nil {
		return nil, err
	}

	log.Println("Database migration completed")

	var count int64
	db.Model(&models.User{}).Count(&count)
	if count == 0 {
		log.Println("No users found. Database is ready for registrations.")
		log.Println("Tip: Register with role 'admin' to access admin features")
	}

	return db, nil
}

// setupRoutes configures all application routes
func setupRoutes(
	router *gin.Engine,
	db *gorm.DB,
	authHandler *handlers.AuthHandler,
	profileHandler *handlers.ProfileHandler,
	mfaHandler *handlers.MFAHandler,
	oauthHandler *handlers.OAuthHandler,
	apiKeyHandler *handlers.APIKeyHandler,
	rateLimiter *middleware.RateLimiter,
	tokenService *services.TokenService,
	auditService *services.AuditService,
) {
	// Apply global middleware
	router.Use(middleware.CORSMiddleware())
	router.Use(middleware.RateLimitMiddleware(rateLimiter))

	// Health check endpoint
	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":  "healthy",
			"service": "sentinel-iam",
		})
	})

	// OpenAPI documentation with Scalar UI
	router.GET("/docs/*any", openapiui.WrapHandler(openapiui.Config{
		SpecURL:      "/docs/openapi.json",
		SpecFilePath: "./docs/swagger.json",
		Title:        "Sentinel IAM API",
		Theme:        "dark",
	}))

	// Root redirect
	router.GET("/", func(c *gin.Context) {
		c.Redirect(http.StatusFound, "/login")
	})

	// Public routes (no authentication required)
	publicRoutes := router.Group("/")
	{
		publicRoutes.GET("/login", authHandler.ShowLoginPage)
		publicRoutes.POST("/login", authHandler.Login)
		publicRoutes.GET("/register", authHandler.ShowRegisterPage)
		publicRoutes.POST("/register", authHandler.Register)

		// Password reset
		publicRoutes.GET("/forgot-password", authHandler.ShowForgotPassword)
		publicRoutes.POST("/forgot-password", authHandler.ForgotPassword)
		publicRoutes.GET("/reset-password", authHandler.ShowResetPassword)
		publicRoutes.POST("/reset-password", authHandler.ResetPassword)

		// Email verification
		publicRoutes.GET("/verify-email", authHandler.VerifyEmail)

		// MFA verification (during login)
		publicRoutes.GET("/mfa/verify", mfaHandler.ShowMFAVerify)
		publicRoutes.POST("/mfa/verify", mfaHandler.VerifyMFA)

		// OAuth routes
		publicRoutes.GET("/auth/google", oauthHandler.GoogleLogin)
		publicRoutes.GET("/auth/google/callback", oauthHandler.GoogleCallback)
		publicRoutes.GET("/auth/github", oauthHandler.GitHubLogin)
		publicRoutes.GET("/auth/github/callback", oauthHandler.GitHubCallback)
	}

	// Protected routes (authentication required)
	protectedRoutes := router.Group("/")
	protectedRoutes.Use(middleware.AuthMiddleware([]byte(JWTSecret)))
	{
		// Dashboard
		protectedRoutes.GET("/dashboard", authHandler.ShowDashboard)
		protectedRoutes.GET("/logout", authHandler.Logout)

		// Profile management
		protectedRoutes.GET("/profile", profileHandler.ShowProfile)
		protectedRoutes.POST("/profile", profileHandler.UpdateProfile)
		protectedRoutes.POST("/profile/password", profileHandler.ChangePassword)

		// MFA setup
		protectedRoutes.GET("/mfa/setup", mfaHandler.ShowMFASetup)
		protectedRoutes.POST("/mfa/enable", mfaHandler.EnableMFA)
		protectedRoutes.POST("/mfa/disable", mfaHandler.DisableMFA)

		// API key management (web UI)
		protectedRoutes.GET("/api-keys", apiKeyHandler.ShowAPIKeys)
		protectedRoutes.POST("/api-keys", apiKeyHandler.CreateAPIKey)
		protectedRoutes.POST("/api-keys/:id/revoke", apiKeyHandler.RevokeAPIKey)

		// Token management
		protectedRoutes.POST("/auth/refresh", authHandler.RefreshToken)
		protectedRoutes.POST("/auth/revoke-all", authHandler.RevokeAllSessions)

		// Resend verification email
		protectedRoutes.POST("/resend-verification", authHandler.ResendVerification)

		// Integration endpoint
		protectedRoutes.POST("/integrate", authHandler.IntegrationSetup)
	}

	// API routes (JWT or API key authentication)
	apiRoutes := router.Group("/api")
	apiRoutes.Use(middleware.AuthMiddleware([]byte(JWTSecret)))
	{
		// API key management (JSON API)
		apiRoutes.GET("/api-keys", apiKeyHandler.ListAPIKeysJSON)
		apiRoutes.POST("/api-keys", apiKeyHandler.CreateAPIKeyJSON)
		apiRoutes.DELETE("/api-keys/:id", apiKeyHandler.RevokeAPIKey)
	}

	// Admin-only API routes
	adminRoutes := router.Group("/api")
	adminRoutes.Use(middleware.AuthMiddleware([]byte(JWTSecret)))
	adminRoutes.Use(middleware.AdminOnly())
	{
		adminRoutes.GET("/users", authHandler.GetUsers)
		adminRoutes.POST("/users/:id/deactivate", authHandler.DeactivateUser)
		adminRoutes.POST("/users/:id/activate", authHandler.ActivateUser)
		adminRoutes.GET("/audit-logs", authHandler.GetAuditLogs)
	}

	// API key authenticated routes (alternative to JWT)
	apiKeyRoutes := router.Group("/api/v1")
	apiKeyRoutes.Use(middleware.APIKeyMiddleware(db))
	{
		apiKeyRoutes.GET("/me", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"user_id":  c.GetUint("user_id"),
				"username": c.GetString("username"),
				"role":     c.GetString("role"),
			})
		})
		apiKeyRoutes.GET("/users", authHandler.GetUsers)
	}

	log.Println("Routes configured successfully")
}

// printStartupInfo displays helpful information when the server starts
func printStartupInfo(oauthConfig *config.OAuthConfig, emailService *services.EmailService) {
	separator := "============================================================"
	log.Println("\n" + separator)
	log.Println("Sentinel IAM Demo - Identity & Access Management System")
	log.Println(separator)
	log.Println("\nProject Overview:")
	log.Println("   Full-featured IAM demo with authentication, authorization,")
	log.Println("   MFA, OAuth, API keys, and comprehensive audit logging.")
	log.Println("\nKey Features:")
	log.Println("   - User registration with password policy enforcement")
	log.Println("   - JWT-based authentication with refresh tokens")
	log.Println("   - Two-factor authentication (TOTP)")
	log.Println("   - OAuth 2.0 (Google, GitHub)")
	log.Println("   - API key management")
	log.Println("   - Role-based access control (RBAC)")
	log.Println("   - Comprehensive audit logging")
	log.Println("   - Rate limiting and account lockout")
	log.Println("   - Email verification and password reset")
	log.Println("\nAccess Points:")
	log.Printf("   - Login:         http://localhost:%s/login\n", ServerPort)
	log.Printf("   - Register:      http://localhost:%s/register\n", ServerPort)
	log.Printf("   - Dashboard:     http://localhost:%s/dashboard\n", ServerPort)
	log.Printf("   - Profile:       http://localhost:%s/profile\n", ServerPort)
	log.Printf("   - API Keys:      http://localhost:%s/api-keys\n", ServerPort)
	log.Printf("   - API Docs:      http://localhost:%s/docs\n", ServerPort)
	log.Printf("   - Health:        http://localhost:%s/health\n", ServerPort)

	log.Println("\nService Status:")
	if emailService.IsEnabled() {
		log.Println("   - Email:  Enabled (Resend)")
	} else {
		log.Println("   - Email:  Disabled (set RESEND_API_KEY)")
	}
	if oauthConfig.IsGoogleEnabled() {
		log.Println("   - Google OAuth: Enabled")
	} else {
		log.Println("   - Google OAuth: Disabled")
	}
	if oauthConfig.IsGitHubEnabled() {
		log.Println("   - GitHub OAuth: Enabled")
	} else {
		log.Println("   - GitHub OAuth: Disabled")
	}

	log.Println("\n" + separator + "\n")

	if os.Getenv("GIN_MODE") == "release" {
		log.Println("[PROD] Running in PRODUCTION mode")
	} else {
		log.Println("[DEV] Running in DEVELOPMENT mode")
		log.Println("   Set GIN_MODE=release for production")
	}
}
