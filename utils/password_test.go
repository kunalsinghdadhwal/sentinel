package utils

import (
	"testing"
)

func TestPasswordPolicy_ValidPassword(t *testing.T) {
	policy := DefaultPasswordPolicy()

	tests := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{
			name:     "Valid password with all requirements",
			password: "TestPass123!",
			wantErr:  false,
		},
		{
			name:     "Valid complex password",
			password: "MyS3cur3P@ssword!",
			wantErr:  false,
		},
		{
			name:     "Too short",
			password: "Te$t1",
			wantErr:  true,
		},
		{
			name:     "No uppercase",
			password: "testpass123!",
			wantErr:  true,
		},
		{
			name:     "No lowercase",
			password: "TESTPASS123!",
			wantErr:  true,
		},
		{
			name:     "No digit",
			password: "TestPassword!",
			wantErr:  true,
		},
		{
			name:     "No special character",
			password: "TestPass123",
			wantErr:  true,
		},
		{
			name:     "Common password",
			password: "Password123!",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := policy.ValidatePassword(tt.password)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePassword() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetPasswordRequirements(t *testing.T) {
	policy := DefaultPasswordPolicy()
	requirements := policy.GetPasswordRequirements()

	if len(requirements) == 0 {
		t.Error("Expected password requirements, got none")
	}

	// Should have at least 5 requirements (length, upper, lower, digit, special)
	if len(requirements) < 5 {
		t.Errorf("Expected at least 5 requirements, got %d", len(requirements))
	}
}

func TestDefaultPasswordPolicy(t *testing.T) {
	policy := DefaultPasswordPolicy()

	if policy.MinLength != 8 {
		t.Errorf("Expected MinLength 8, got %d", policy.MinLength)
	}

	if !policy.RequireUppercase {
		t.Error("Expected RequireUppercase to be true")
	}

	if !policy.RequireLowercase {
		t.Error("Expected RequireLowercase to be true")
	}

	if !policy.RequireDigit {
		t.Error("Expected RequireDigit to be true")
	}

	if !policy.RequireSpecial {
		t.Error("Expected RequireSpecial to be true")
	}

	if !policy.DisallowCommon {
		t.Error("Expected DisallowCommon to be true")
	}
}
