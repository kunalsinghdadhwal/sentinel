package utils

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
)

// PasswordPolicy defines the requirements for valid passwords
type PasswordPolicy struct {
	MinLength        int
	MaxLength        int
	RequireUppercase bool
	RequireLowercase bool
	RequireDigit     bool
	RequireSpecial   bool
	DisallowCommon   bool
}

// DefaultPasswordPolicy returns the default password requirements
func DefaultPasswordPolicy() *PasswordPolicy {
	return &PasswordPolicy{
		MinLength:        8,
		MaxLength:        128,
		RequireUppercase: true,
		RequireLowercase: true,
		RequireDigit:     true,
		RequireSpecial:   true,
		DisallowCommon:   true,
	}
}

// CommonPasswords is a list of commonly used passwords to disallow
var CommonPasswords = []string{
	"password", "12345678", "qwerty123", "admin123", "letmein",
	"welcome1", "monkey123", "dragon123", "master123", "password1",
	"123456789", "password123", "iloveyou1", "princess1", "adminadmin",
}

// ValidatePassword checks if a password meets the policy requirements
func (p *PasswordPolicy) ValidatePassword(password string) error {
	if len(password) < p.MinLength {
		return errors.New("password must be at least 8 characters long")
	}

	if len(password) > p.MaxLength {
		return errors.New("password must be less than 128 characters")
	}

	if p.RequireUppercase {
		hasUpper := false
		for _, c := range password {
			if unicode.IsUpper(c) {
				hasUpper = true
				break
			}
		}
		if !hasUpper {
			return errors.New("password must contain at least one uppercase letter")
		}
	}

	if p.RequireLowercase {
		hasLower := false
		for _, c := range password {
			if unicode.IsLower(c) {
				hasLower = true
				break
			}
		}
		if !hasLower {
			return errors.New("password must contain at least one lowercase letter")
		}
	}

	if p.RequireDigit {
		hasDigit := false
		for _, c := range password {
			if unicode.IsDigit(c) {
				hasDigit = true
				break
			}
		}
		if !hasDigit {
			return errors.New("password must contain at least one digit")
		}
	}

	if p.RequireSpecial {
		specialPattern := regexp.MustCompile(`[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]`)
		if !specialPattern.MatchString(password) {
			return errors.New("password must contain at least one special character (!@#$%^&*...)")
		}
	}

	if p.DisallowCommon {
		lowerPassword := strings.ToLower(password)
		for _, common := range CommonPasswords {
			if strings.Contains(lowerPassword, common) {
				return errors.New("password is too common, please choose a stronger password")
			}
		}
	}

	return nil
}

// GetPasswordRequirements returns a human-readable list of requirements
func (p *PasswordPolicy) GetPasswordRequirements() []string {
	requirements := []string{}

	requirements = append(requirements, "At least 8 characters long")

	if p.RequireUppercase {
		requirements = append(requirements, "At least one uppercase letter (A-Z)")
	}
	if p.RequireLowercase {
		requirements = append(requirements, "At least one lowercase letter (a-z)")
	}
	if p.RequireDigit {
		requirements = append(requirements, "At least one digit (0-9)")
	}
	if p.RequireSpecial {
		requirements = append(requirements, "At least one special character (!@#$%^&*)")
	}
	if p.DisallowCommon {
		requirements = append(requirements, "Cannot be a commonly used password")
	}

	return requirements
}
