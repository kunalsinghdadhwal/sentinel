package models

import (
	"time"

	"gorm.io/gorm"
)

// User represents a user in the IAM system
// This model demonstrates core identity management concepts:
// - Unique identifiers for each user
// - Secure password storage (hashed, never plain-text)
// - Role-Based Access Control (RBAC) through the Role field
type User struct {
	gorm.Model                      // Includes ID, CreatedAt, UpdatedAt, DeletedAt
	Username      string            `gorm:"uniqueIndex;not null" json:"username"`
	Email         string            `gorm:"uniqueIndex" json:"email,omitempty"`
	Password      string            `gorm:"not null" json:"-"`
	Role          string            `gorm:"default:'user'" json:"role"`
	IsActive      bool              `gorm:"default:true" json:"is_active"`
	EmailVerified bool              `gorm:"default:false" json:"email_verified"`
	MFAEnabled    bool              `gorm:"default:false" json:"mfa_enabled"`
	DeactivatedAt *time.Time        `json:"deactivated_at,omitempty"`
	DeactivatedBy *uint             `json:"deactivated_by,omitempty"`
	LastLoginAt   *time.Time        `json:"last_login_at,omitempty"`
	LastLoginIP   string            `json:"last_login_ip,omitempty"`
}

// TableName specifies the table name for the User model
func (User) TableName() string {
	return "users"
}

// IsAdmin checks if the user has admin privileges
// This is a simple example of role-based authorization logic
func (u *User) IsAdmin() bool {
	return u.Role == "admin"
}

// CanLogin checks if the user is allowed to login
func (u *User) CanLogin() bool {
	return u.IsActive && u.DeletedAt.Time.IsZero()
}

// RequiresMFA checks if MFA is required for this user
func (u *User) RequiresMFA() bool {
	return u.MFAEnabled
}

// UserRepository provides methods for user operations
type UserRepository struct {
	DB *gorm.DB
}

// NewUserRepository creates a new user repository
func NewUserRepository(db *gorm.DB) *UserRepository {
	return &UserRepository{DB: db}
}

// FindByID retrieves a user by ID
func (r *UserRepository) FindByID(id uint) (*User, error) {
	var user User
	err := r.DB.First(&user, id).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// FindByUsername retrieves a user by username
func (r *UserRepository) FindByUsername(username string) (*User, error) {
	var user User
	err := r.DB.Where("username = ?", username).First(&user).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// FindByEmail retrieves a user by email
func (r *UserRepository) FindByEmail(email string) (*User, error) {
	var user User
	err := r.DB.Where("email = ?", email).First(&user).Error
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// Create adds a new user
func (r *UserRepository) Create(user *User) error {
	return r.DB.Create(user).Error
}

// Update updates a user
func (r *UserRepository) Update(user *User) error {
	return r.DB.Save(user).Error
}

// UpdatePassword updates only the password field
func (r *UserRepository) UpdatePassword(userID uint, hashedPassword string) error {
	return r.DB.Model(&User{}).Where("id = ?", userID).Update("password", hashedPassword).Error
}

// UpdateEmail updates only the email field
func (r *UserRepository) UpdateEmail(userID uint, email string) error {
	return r.DB.Model(&User{}).Where("id = ?", userID).Updates(map[string]interface{}{
		"email":          email,
		"email_verified": false,
	}).Error
}

// VerifyEmail marks the email as verified
func (r *UserRepository) VerifyEmail(userID uint) error {
	return r.DB.Model(&User{}).Where("id = ?", userID).Update("email_verified", true).Error
}

// SetMFAEnabled enables or disables MFA for a user
func (r *UserRepository) SetMFAEnabled(userID uint, enabled bool) error {
	return r.DB.Model(&User{}).Where("id = ?", userID).Update("mfa_enabled", enabled).Error
}

// Deactivate deactivates a user account
func (r *UserRepository) Deactivate(userID uint, deactivatedBy uint) error {
	now := time.Now()
	return r.DB.Model(&User{}).Where("id = ?", userID).Updates(map[string]interface{}{
		"is_active":      false,
		"deactivated_at": &now,
		"deactivated_by": &deactivatedBy,
	}).Error
}

// Activate activates a user account
func (r *UserRepository) Activate(userID uint) error {
	return r.DB.Model(&User{}).Where("id = ?", userID).Updates(map[string]interface{}{
		"is_active":      true,
		"deactivated_at": nil,
		"deactivated_by": nil,
	}).Error
}

// UpdateLastLogin updates the last login timestamp and IP
func (r *UserRepository) UpdateLastLogin(userID uint, ip string) error {
	now := time.Now()
	return r.DB.Model(&User{}).Where("id = ?", userID).Updates(map[string]interface{}{
		"last_login_at": &now,
		"last_login_ip": ip,
	}).Error
}

// FindAll retrieves all users
func (r *UserRepository) FindAll() ([]User, error) {
	var users []User
	err := r.DB.Find(&users).Error
	return users, err
}

// FindActive retrieves all active users
func (r *UserRepository) FindActive() ([]User, error) {
	var users []User
	err := r.DB.Where("is_active = ?", true).Find(&users).Error
	return users, err
}

// Count returns the total number of users
func (r *UserRepository) Count() (int64, error) {
	var count int64
	err := r.DB.Model(&User{}).Count(&count).Error
	return count, err
}
