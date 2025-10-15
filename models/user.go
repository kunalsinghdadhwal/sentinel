package models

import (
	"gorm.io/gorm"
)

// User represents a user in the IAM system
// This model demonstrates core identity management concepts:
// - Unique identifiers for each user
// - Secure password storage (hashed, never plain-text)
// - Role-Based Access Control (RBAC) through the Role field
type User struct {
	gorm.Model        // Includes ID, CreatedAt, UpdatedAt, DeletedAt
	Username   string `gorm:"uniqueIndex;not null" json:"username"` // Unique username for login
	Password   string `gorm:"not null" json:"-"`                    // Hashed password, excluded from JSON
	Role       string `gorm:"default:'user'" json:"role"`           // Role: "user" or "admin"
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
