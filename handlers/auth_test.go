package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/kunalsinghdadhwal/sentinel/middleware"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func setupTestDB(t *testing.T) *gorm.DB {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("Failed to connect to test database: %v", err)
	}

	// Auto-migrate models
	db.AutoMigrate(
		&models.User{},
		&models.AuditLog{},
		&models.RefreshToken{},
		&models.VerificationToken{},
		&models.UserMFA{},
		&models.APIKey{},
	)

	return db
}

func setupTestRouter(db *gorm.DB) (*gin.Engine, *AuthHandler) {
	gin.SetMode(gin.TestMode)

	auditService := services.NewAuditService(db)
	emailService := services.NewEmailService()
	tokenService := services.NewTokenService(db, "test-secret", 15*60, 7*24*60*60)
	loginRateLimiter := middleware.NewLoginRateLimiter(5, 15*60)

	handler := NewAuthHandler(db, "test-secret", auditService, emailService, tokenService, loginRateLimiter)

	router := gin.Default()
	router.LoadHTMLGlob("../templates/*")

	return router, handler
}

func TestShowLoginPage(t *testing.T) {
	db := setupTestDB(t)
	router, handler := setupTestRouter(db)

	router.GET("/login", handler.ShowLoginPage)

	req, _ := http.NewRequest("GET", "/login", nil)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, w.Code)
	}
}

func TestShowRegisterPage(t *testing.T) {
	db := setupTestDB(t)
	router, handler := setupTestRouter(db)

	router.GET("/register", handler.ShowRegisterPage)

	req, _ := http.NewRequest("GET", "/register", nil)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status %d, got %d", http.StatusOK, w.Code)
	}
}

func TestRegisterUser(t *testing.T) {
	db := setupTestDB(t)
	router, handler := setupTestRouter(db)

	router.POST("/register", handler.Register)

	form := url.Values{}
	form.Add("username", "testuser")
	form.Add("email", "test@example.com")
	form.Add("password", "TestPass123!")
	form.Add("role", "user")

	req, _ := http.NewRequest("POST", "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	// Should redirect to login after successful registration
	if w.Code != http.StatusSeeOther {
		t.Errorf("Expected status %d, got %d", http.StatusSeeOther, w.Code)
	}

	// Verify user was created
	var user models.User
	if err := db.Where("username = ?", "testuser").First(&user).Error; err != nil {
		t.Errorf("User was not created: %v", err)
	}

	if user.Email != "test@example.com" {
		t.Errorf("Expected email 'test@example.com', got '%s'", user.Email)
	}

	if user.Role != "user" {
		t.Errorf("Expected role 'user', got '%s'", user.Role)
	}
}

func TestRegisterUserWeakPassword(t *testing.T) {
	db := setupTestDB(t)
	router, handler := setupTestRouter(db)

	router.POST("/register", handler.Register)

	form := url.Values{}
	form.Add("username", "testuser")
	form.Add("password", "weak") // Too short, no uppercase, no digit, no special char

	req, _ := http.NewRequest("POST", "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	// Should return bad request due to weak password
	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected status %d for weak password, got %d", http.StatusBadRequest, w.Code)
	}
}

func TestRegisterDuplicateUsername(t *testing.T) {
	db := setupTestDB(t)
	router, handler := setupTestRouter(db)

	router.POST("/register", handler.Register)

	// Create first user
	form := url.Values{}
	form.Add("username", "testuser")
	form.Add("password", "TestPass123!")

	req, _ := http.NewRequest("POST", "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	// Try to create user with same username
	form2 := url.Values{}
	form2.Add("username", "testuser")
	form2.Add("password", "AnotherPass123!")

	req2, _ := http.NewRequest("POST", "/register", strings.NewReader(form2.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)

	if w2.Code != http.StatusConflict {
		t.Errorf("Expected status %d for duplicate username, got %d", http.StatusConflict, w2.Code)
	}
}

func TestLoginInvalidCredentials(t *testing.T) {
	db := setupTestDB(t)
	router, handler := setupTestRouter(db)

	router.POST("/login", handler.Login)

	form := url.Values{}
	form.Add("email", "nonexistent@example.com")
	form.Add("password", "wrongpassword")

	req, _ := http.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status %d, got %d", http.StatusUnauthorized, w.Code)
	}
}
