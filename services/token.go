package services

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"
)

// TokenService handles JWT and refresh token operations
type TokenService struct {
	repo                *models.RefreshTokenRepository
	jwtSecret           []byte
	accessTokenExpiry   time.Duration
	refreshTokenExpiry  time.Duration
}

// JWTClaims defines the JWT claims structure
type JWTClaims struct {
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// NewTokenService creates a new token service
func NewTokenService(db *gorm.DB, jwtSecret string, accessExpiry, refreshExpiry time.Duration) *TokenService {
	return &TokenService{
		repo:               models.NewRefreshTokenRepository(db),
		jwtSecret:          []byte(jwtSecret),
		accessTokenExpiry:  accessExpiry,
		refreshTokenExpiry: refreshExpiry,
	}
}

// TokenPair represents an access token and refresh token pair
type TokenPair struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	TokenType    string    `json:"token_type"`
}

// GenerateTokenPair creates a new access token and refresh token
func (s *TokenService) GenerateTokenPair(c *gin.Context, user *models.User) (*TokenPair, error) {
	// Generate access token
	accessToken, expiresAt, err := s.generateAccessToken(user)
	if err != nil {
		return nil, err
	}

	// Generate refresh token
	refreshToken, err := s.generateRefreshToken(c, user)
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    expiresAt,
		TokenType:    "Bearer",
	}, nil
}

func (s *TokenService) generateAccessToken(user *models.User) (string, time.Time, error) {
	expiresAt := time.Now().Add(s.accessTokenExpiry)

	claims := JWTClaims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "iam-demo",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(s.jwtSecret)
	if err != nil {
		return "", time.Time{}, err
	}

	return tokenString, expiresAt, nil
}

func (s *TokenService) generateRefreshToken(c *gin.Context, user *models.User) (string, error) {
	// Generate a secure random token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", err
	}
	token := base64.URLEncoding.EncodeToString(tokenBytes)

	// Store the refresh token
	refreshToken := &models.RefreshToken{
		UserID:    user.ID,
		Token:     token,
		ExpiresAt: time.Now().Add(s.refreshTokenExpiry),
		IPAddress: c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}

	if err := s.repo.Create(refreshToken); err != nil {
		return "", err
	}

	return token, nil
}

// RefreshAccessToken creates a new access token using a valid refresh token
func (s *TokenService) RefreshAccessToken(refreshToken string, db *gorm.DB) (string, time.Time, error) {
	rt, err := s.repo.FindByToken(refreshToken)
	if err != nil {
		return "", time.Time{}, errors.New("invalid refresh token")
	}

	if !rt.IsValid() {
		return "", time.Time{}, errors.New("refresh token expired or revoked")
	}

	// Fetch user
	var user models.User
	if err := db.First(&user, rt.UserID).Error; err != nil {
		return "", time.Time{}, errors.New("user not found")
	}

	// Check if user is active
	if !user.IsActive {
		return "", time.Time{}, errors.New("user account is deactivated")
	}

	return s.generateAccessToken(&user)
}

// RevokeRefreshToken revokes a single refresh token
func (s *TokenService) RevokeRefreshToken(token string) error {
	return s.repo.Revoke(token)
}

// RevokeAllUserTokens revokes all refresh tokens for a user
func (s *TokenService) RevokeAllUserTokens(userID uint) error {
	return s.repo.RevokeAllForUser(userID)
}

// ValidateAccessToken validates an access token and returns the claims
func (s *TokenService) ValidateAccessToken(tokenString string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &JWTClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return s.jwtSecret, nil
	})

	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}

// GetActiveSessionsCount returns the number of active sessions for a user
func (s *TokenService) GetActiveSessionsCount(userID uint) (int64, error) {
	return s.repo.CountActiveForUser(userID)
}

// CleanupExpiredTokens removes expired refresh tokens
func (s *TokenService) CleanupExpiredTokens() error {
	return s.repo.DeleteExpired()
}
