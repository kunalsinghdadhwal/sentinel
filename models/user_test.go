package models

import (
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func setupTestDB(t *testing.T) *gorm.DB {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("Failed to connect to test database: %v", err)
	}

	db.AutoMigrate(&User{})

	return db
}

func TestUserIsAdmin(t *testing.T) {
	tests := []struct {
		name     string
		role     string
		expected bool
	}{
		{"Admin role", "admin", true},
		{"User role", "user", false},
		{"Empty role", "", false},
		{"Other role", "moderator", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &User{Role: tt.role}
			if got := user.IsAdmin(); got != tt.expected {
				t.Errorf("IsAdmin() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestUserRepository_Create(t *testing.T) {
	db := setupTestDB(t)
	repo := NewUserRepository(db)

	user := &User{
		Username: "testuser",
		Email:    "test@example.com",
		Password: "hashedpassword",
		Role:     "user",
		IsActive: true,
	}

	err := repo.Create(user)
	if err != nil {
		t.Errorf("Failed to create user: %v", err)
	}

	if user.ID == 0 {
		t.Error("Expected user ID to be set after creation")
	}
}

func TestUserRepository_FindByUsername(t *testing.T) {
	db := setupTestDB(t)
	repo := NewUserRepository(db)

	// Create test user
	user := &User{
		Username: "findme",
		Password: "hashedpassword",
		Role:     "user",
		IsActive: true,
	}
	repo.Create(user)

	// Find by username
	found, err := repo.FindByUsername("findme")
	if err != nil {
		t.Errorf("Failed to find user: %v", err)
	}

	if found.Username != "findme" {
		t.Errorf("Expected username 'findme', got '%s'", found.Username)
	}

	// Try to find non-existent user
	_, err = repo.FindByUsername("nonexistent")
	if err == nil {
		t.Error("Expected error for non-existent user")
	}
}

func TestUserRepository_FindByEmail(t *testing.T) {
	db := setupTestDB(t)
	repo := NewUserRepository(db)

	// Create test user
	user := &User{
		Username: "emailuser",
		Email:    "findme@example.com",
		Password: "hashedpassword",
		Role:     "user",
		IsActive: true,
	}
	repo.Create(user)

	// Find by email
	found, err := repo.FindByEmail("findme@example.com")
	if err != nil {
		t.Errorf("Failed to find user by email: %v", err)
	}

	if found.Email != "findme@example.com" {
		t.Errorf("Expected email 'findme@example.com', got '%s'", found.Email)
	}
}

func TestUserRepository_Deactivate(t *testing.T) {
	db := setupTestDB(t)
	repo := NewUserRepository(db)

	// Create test user
	user := &User{
		Username: "toDeactivate",
		Password: "hashedpassword",
		Role:     "user",
		IsActive: true,
	}
	repo.Create(user)

	// Deactivate user
	err := repo.Deactivate(user.ID, 1) // Deactivated by user 1
	if err != nil {
		t.Errorf("Failed to deactivate user: %v", err)
	}

	// Verify user is deactivated
	found, _ := repo.FindByID(user.ID)
	if found.IsActive {
		t.Error("Expected user to be deactivated")
	}

	if found.DeactivatedBy == nil {
		t.Error("Expected DeactivatedBy to be set")
	}
}

func TestUserRepository_Activate(t *testing.T) {
	db := setupTestDB(t)
	repo := NewUserRepository(db)

	// Create deactivated user
	user := &User{
		Username: "toActivate",
		Password: "hashedpassword",
		Role:     "user",
		IsActive: false,
	}
	repo.Create(user)

	// Activate user
	err := repo.Activate(user.ID)
	if err != nil {
		t.Errorf("Failed to activate user: %v", err)
	}

	// Verify user is activated
	found, _ := repo.FindByID(user.ID)
	if !found.IsActive {
		t.Error("Expected user to be activated")
	}
}

func TestUserRepository_Count(t *testing.T) {
	db := setupTestDB(t)
	repo := NewUserRepository(db)

	// Initially should be 0
	count, _ := repo.Count()
	if count != 0 {
		t.Errorf("Expected 0 users, got %d", count)
	}

	// Create some users with unique emails
	repo.Create(&User{Username: "user1", Email: "user1@test.com", Password: "pass", Role: "user", IsActive: true})
	repo.Create(&User{Username: "user2", Email: "user2@test.com", Password: "pass", Role: "user", IsActive: true})

	count, _ = repo.Count()
	if count != 2 {
		t.Errorf("Expected 2 users, got %d", count)
	}
}
