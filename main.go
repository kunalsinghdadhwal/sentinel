package main

import (
	"github.com/kunalsinghdadhwal/sentinel/handlers"
	"github.com/kunalsinghdadhwal/sentinel/middleware"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"log"
	"os"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Configuration constants
// In production, these should be environment variables or config files
const (
	JWTSecret  = "your-secret-key-change-this-in-production-use-env-var" // IMPORTANT: Use env var in production
	ServerPort = "8080"
	DBFile     = "users.db"
)

func main() {
	// Initialize logger
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("Starting Simple IAM Demo Application...")

	// Initialize database
	db, err := initDatabase()
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	log.Println("Database initialized successfully")

	// Initialize Gin router
	// Use gin.Default() for development (includes logger and recovery middleware)
	// Use gin.New() + custom middleware for production
	router := gin.Default()

	// Load HTML templates
	// Templates are embedded in the binary for easy deployment
	router.LoadHTMLGlob("templates/*")
	log.Println("HTML templates loaded")

	// Initialize handlers
	authHandler := handlers.NewAuthHandler(db, JWTSecret)

	// Set up routes
	setupRoutes(router, authHandler)

	// Print startup information
	printStartupInfo()

	// Start server
	log.Printf("Server starting on http://localhost:%s", ServerPort)
	if err := router.Run(":" + ServerPort); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

// initDatabase initializes the SQLite database and runs migrations
func initDatabase() (*gorm.DB, error) {
	// Configure GORM logger for development
	gormLogger := logger.Default.LogMode(logger.Info)

	// Open SQLite database
	// SQLite is perfect for demos - no separate server needed
	// For production, use PostgreSQL, MySQL, or other robust RDBMS
	db, err := gorm.Open(sqlite.Open(DBFile), &gorm.Config{
		Logger: gormLogger,
	})
	if err != nil {
		return nil, err
	}

	// Auto-migrate database schema
	// GORM will create tables and columns based on model definitions
	// This is safe for development; use proper migrations in production
	if err := db.AutoMigrate(&models.User{}); err != nil {
		return nil, err
	}

	log.Println("Database migration completed")

	// Create default admin user if not exists (for demo purposes)
	var count int64
	db.Model(&models.User{}).Count(&count)
	if count == 0 {
		log.Println("No users found. Database is ready for registrations.")
		log.Println("Tip: Register with role 'admin' to access admin features")
	}

	return db, nil
}

// setupRoutes configures all application routes
// Routes are organized into public (no auth) and protected (auth required) groups
func setupRoutes(router *gin.Engine, authHandler *handlers.AuthHandler) {
	// Root redirect to login
	router.GET("/", func(c *gin.Context) {
		c.Redirect(302, "/login")
	})

	// Public routes (no authentication required)
	// These are accessible to anyone and handle initial user onboarding
	publicRoutes := router.Group("/")
	{
		publicRoutes.GET("/login", authHandler.ShowLoginPage)
		publicRoutes.POST("/login", authHandler.Login)
		publicRoutes.GET("/register", authHandler.ShowRegisterPage)
		publicRoutes.POST("/register", authHandler.Register)
	}

	// Protected routes (authentication required)
	// All routes in this group require a valid JWT token
	// This demonstrates access control - a fundamental IAM concept
	protectedRoutes := router.Group("/")
	protectedRoutes.Use(middleware.AuthMiddleware([]byte(JWTSecret)))
	{
		// User dashboard - accessible to all authenticated users
		protectedRoutes.GET("/dashboard", authHandler.ShowDashboard)
		
		// Logout - clears session
		protectedRoutes.GET("/logout", authHandler.Logout)
		
		// Integration endpoint - simulates client tenant setup
		// In real IAM systems, this would handle SSO config, SCIM, etc.
		protectedRoutes.POST("/integrate", authHandler.IntegrationSetup)
	}

	// Admin-only API routes
	// These require both authentication AND admin role
	// Demonstrates layered authorization (identity + permissions)
	adminRoutes := router.Group("/api")
	adminRoutes.Use(middleware.AuthMiddleware([]byte(JWTSecret)))
	adminRoutes.Use(middleware.AdminOnly())
	{
		// Get all users - admin only
		adminRoutes.GET("/users", authHandler.GetUsers)
	}

	log.Println("Routes configured successfully")
}

// printStartupInfo displays helpful information when the server starts
func printStartupInfo() {
	separator := "============================================================"
	log.Println("\n" + separator)
	log.Println("Simple IAM Demo - Identity & Access Management System")
	log.Println(separator)
	log.Println("\nProject Overview:")
	log.Println("   This is a full-stack IAM demo showcasing authentication,")
	log.Println("   authorization, and role-based access control (RBAC).")
	log.Println("\nKey Features:")
	log.Println("   - User registration and login")
	log.Println("   - JWT-based authentication (stateless sessions)")
	log.Println("   - Bcrypt password hashing")
	log.Println("   - Role-based access control (user vs admin)")
	log.Println("   - Protected dashboard with user context")
	log.Println("   - Admin panel for user management")
	log.Println("   - Mock integration API for tenant setup")
	log.Println("\nAccess Points:")
	log.Printf("   - Home/Login:    http://localhost:%s/login\n", ServerPort)
	log.Printf("   - Register:      http://localhost:%s/register\n", ServerPort)
	log.Printf("   - Dashboard:     http://localhost:%s/dashboard (requires auth)\n", ServerPort)
	log.Printf("   - API (Admin):   http://localhost:%s/api/users (requires admin role)\n", ServerPort)
	log.Println("\nRelevance to IAM/Identity Security:")
	log.Println("   - Authentication: Verifying user identity (login)")
	log.Println("   - Authorization: Controlling access based on roles (RBAC)")
	log.Println("   - User Provisioning: Account creation and management")
	log.Println("   - Access Governance: Admin oversight of user accounts")
	log.Println("   - Secure Sessions: JWT tokens with expiration")
	log.Println("   - Integration: API-first design for system connectivity")
	log.Println("\nGetting Started:")
	log.Println("   1. Open http://localhost:8080/register in your browser")
	log.Println("   2. Create an account (try both 'user' and 'admin' roles)")
	log.Println("   3. Login and explore the dashboard")
	log.Println("   4. Admins can view the user management panel")
	log.Println("\nSecurity Notes:")
	log.Println("   - Passwords are hashed with bcrypt (cost factor 12)")
	log.Println("   - JWT tokens expire after 24 hours")
	log.Println("   - HttpOnly cookies prevent XSS attacks")
	log.Println("   - In production: Use HTTPS, env vars for secrets, proper DB")
	log.Println("\n" + separator + "\n")

	// Check if running in production mode
	if os.Getenv("GIN_MODE") == "release" {
		log.Println("[WARN] Running in PRODUCTION mode")
	} else {
		log.Println("[INFO] Running in DEVELOPMENT mode")
		log.Println("   Set GIN_MODE=release for production")
	}
}
