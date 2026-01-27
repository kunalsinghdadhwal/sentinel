package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kunalsinghdadhwal/sentinel/config"
	"github.com/kunalsinghdadhwal/sentinel/models"
	"github.com/kunalsinghdadhwal/sentinel/services"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
)

// OAuthHandler handles OAuth authentication flows
type OAuthHandler struct {
	DB           *gorm.DB
	Config       *config.OAuthConfig
	JWTSecret    []byte
	UserRepo     *models.UserRepository
	OAuthRepo    *models.OAuthAccountRepository
	AuditService *services.AuditService
}

// NewOAuthHandler creates a new OAuth handler
func NewOAuthHandler(db *gorm.DB, oauthConfig *config.OAuthConfig, jwtSecret string, auditService *services.AuditService) *OAuthHandler {
	return &OAuthHandler{
		DB:           db,
		Config:       oauthConfig,
		JWTSecret:    []byte(jwtSecret),
		UserRepo:     models.NewUserRepository(db),
		OAuthRepo:    models.NewOAuthAccountRepository(db),
		AuditService: auditService,
	}
}

// GoogleUserInfo represents Google's user info response
type GoogleUserInfo struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	VerifiedEmail bool   `json:"verified_email"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
}

// GitHubUserInfo represents GitHub's user info response
type GitHubUserInfo struct {
	ID        int    `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	AvatarURL string `json:"avatar_url"`
}

// GitHubEmail represents GitHub email response
type GitHubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

// GoogleLogin initiates Google OAuth flow
func (h *OAuthHandler) GoogleLogin(c *gin.Context) {
	if !h.Config.IsGoogleEnabled() {
		c.HTML(http.StatusServiceUnavailable, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "Google login is not configured",
		})
		return
	}

	state := generateState()
	c.SetCookie("oauth_state", state, 600, "/", "", false, true)

	url := h.Config.Google.AuthCodeURL(state, oauth2.AccessTypeOffline)
	c.Redirect(http.StatusTemporaryRedirect, url)
}

// GoogleCallback handles Google OAuth callback
func (h *OAuthHandler) GoogleCallback(c *gin.Context) {
	if !h.Config.IsGoogleEnabled() {
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_not_configured")
		return
	}

	// Verify state
	state, _ := c.Cookie("oauth_state")
	if state == "" || state != c.Query("state") {
		c.Redirect(http.StatusSeeOther, "/login?error=invalid_state")
		return
	}
	c.SetCookie("oauth_state", "", -1, "/", "", false, true)

	// Exchange code for token
	code := c.Query("code")
	token, err := h.Config.Google.Exchange(context.Background(), code)
	if err != nil {
		log.Printf("Google OAuth exchange error: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_failed")
		return
	}

	// Get user info
	client := h.Config.Google.Client(context.Background(), token)
	resp, err := client.Get("https://www.googleapis.com/oauth2/v2/userinfo")
	if err != nil {
		log.Printf("Google user info error: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_failed")
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var googleUser GoogleUserInfo
	if err := json.Unmarshal(body, &googleUser); err != nil {
		log.Printf("Google user info parse error: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_failed")
		return
	}

	// Process OAuth login/registration
	h.processOAuthLogin(c, models.OAuthProviderGoogle, googleUser.ID, googleUser.Email, googleUser.Name, googleUser.Picture, token)
}

// GitHubLogin initiates GitHub OAuth flow
func (h *OAuthHandler) GitHubLogin(c *gin.Context) {
	if !h.Config.IsGitHubEnabled() {
		c.HTML(http.StatusServiceUnavailable, "login.html", gin.H{
			"title": "Login - IAM Demo",
			"error": "GitHub login is not configured",
		})
		return
	}

	state := generateState()
	c.SetCookie("oauth_state", state, 600, "/", "", false, true)

	url := h.Config.GitHub.AuthCodeURL(state)
	c.Redirect(http.StatusTemporaryRedirect, url)
}

// GitHubCallback handles GitHub OAuth callback
func (h *OAuthHandler) GitHubCallback(c *gin.Context) {
	if !h.Config.IsGitHubEnabled() {
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_not_configured")
		return
	}

	// Verify state
	state, _ := c.Cookie("oauth_state")
	if state == "" || state != c.Query("state") {
		c.Redirect(http.StatusSeeOther, "/login?error=invalid_state")
		return
	}
	c.SetCookie("oauth_state", "", -1, "/", "", false, true)

	// Exchange code for token
	code := c.Query("code")
	token, err := h.Config.GitHub.Exchange(context.Background(), code)
	if err != nil {
		log.Printf("GitHub OAuth exchange error: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_failed")
		return
	}

	// Get user info
	client := h.Config.GitHub.Client(context.Background(), token)
	resp, err := client.Get("https://api.github.com/user")
	if err != nil {
		log.Printf("GitHub user info error: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_failed")
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var githubUser GitHubUserInfo
	if err := json.Unmarshal(body, &githubUser); err != nil {
		log.Printf("GitHub user info parse error: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=oauth_failed")
		return
	}

	// Get primary email if not provided
	email := githubUser.Email
	if email == "" {
		email = h.getGitHubPrimaryEmail(client)
	}

	h.processOAuthLogin(c, models.OAuthProviderGitHub, fmt.Sprintf("%d", githubUser.ID), email, githubUser.Name, githubUser.AvatarURL, token)
}

func (h *OAuthHandler) getGitHubPrimaryEmail(client *http.Client) string {
	resp, err := client.Get("https://api.github.com/user/emails")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var emails []GitHubEmail
	if err := json.Unmarshal(body, &emails); err != nil {
		return ""
	}

	for _, email := range emails {
		if email.Primary && email.Verified {
			return email.Email
		}
	}
	return ""
}

func (h *OAuthHandler) processOAuthLogin(c *gin.Context, provider models.OAuthProvider, providerID, email, name, avatarURL string, token *oauth2.Token) {
	// Check if OAuth account exists
	oauthAccount, err := h.OAuthRepo.FindByProviderID(provider, providerID)

	if err == nil && oauthAccount != nil {
		// Existing OAuth account - log in
		user, err := h.UserRepo.FindByID(oauthAccount.UserID)
		if err != nil {
			c.Redirect(http.StatusSeeOther, "/login?error=user_not_found")
			return
		}

		if !user.IsActive {
			c.Redirect(http.StatusSeeOther, "/login?error=account_deactivated")
			return
		}

		// Update OAuth tokens
		var expiresAt *time.Time
		if !token.Expiry.IsZero() {
			expiresAt = &token.Expiry
		}
		h.OAuthRepo.UpdateTokens(oauthAccount.ID, token.AccessToken, token.RefreshToken, expiresAt)

		// Generate JWT and log in
		h.createSession(c, user)
		h.AuditService.LogLogin(c, user.ID, user.Username)
		h.UserRepo.UpdateLastLogin(user.ID, c.ClientIP())

		c.Redirect(http.StatusSeeOther, "/dashboard")
		return
	}

	// Check if user with email exists
	var user *models.User
	if email != "" {
		user, _ = h.UserRepo.FindByEmail(email)
	}

	if user != nil {
		// Link OAuth to existing user
		var expiresAt *time.Time
		if !token.Expiry.IsZero() {
			expiresAt = &token.Expiry
		}

		oauthAccount = &models.OAuthAccount{
			UserID:       user.ID,
			Provider:     provider,
			ProviderID:   providerID,
			Email:        email,
			Name:         name,
			AvatarURL:    avatarURL,
			AccessToken:  token.AccessToken,
			RefreshToken: token.RefreshToken,
			ExpiresAt:    expiresAt,
		}
		h.OAuthRepo.Create(oauthAccount)

		h.AuditService.LogOAuthLinked(c, user.ID, user.Username, string(provider))
		h.createSession(c, user)
		h.AuditService.LogLogin(c, user.ID, user.Username)

		c.Redirect(http.StatusSeeOther, "/dashboard")
		return
	}

	// Create new user
	username := generateUsername(name, email, provider)
	user = &models.User{
		Username:      username,
		Email:         email,
		Password:      "", // OAuth users don't have passwords
		Role:          "user",
		IsActive:      true,
		EmailVerified: email != "", // Trust OAuth provider's email verification
	}

	if err := h.UserRepo.Create(user); err != nil {
		log.Printf("Error creating OAuth user: %v", err)
		c.Redirect(http.StatusSeeOther, "/login?error=registration_failed")
		return
	}

	// Create OAuth account link
	var expiresAt *time.Time
	if !token.Expiry.IsZero() {
		expiresAt = &token.Expiry
	}

	oauthAccount = &models.OAuthAccount{
		UserID:       user.ID,
		Provider:     provider,
		ProviderID:   providerID,
		Email:        email,
		Name:         name,
		AvatarURL:    avatarURL,
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		ExpiresAt:    expiresAt,
	}
	h.OAuthRepo.Create(oauthAccount)

	h.AuditService.LogRegister(c, user.ID, user.Username)
	h.AuditService.LogOAuthLinked(c, user.ID, user.Username, string(provider))

	h.createSession(c, user)
	c.Redirect(http.StatusSeeOther, "/dashboard")
}

func (h *OAuthHandler) createSession(c *gin.Context, user *models.User) {
	claims := JWTClaims{
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "iam-demo",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(h.JWTSecret)
	if err != nil {
		log.Printf("JWT signing error: %v", err)
		return
	}

	c.SetCookie("token", tokenString, 3600*24, "/", "", false, true)
}

func generateState() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

func generateUsername(name, email string, provider models.OAuthProvider) string {
	if name != "" {
		// Clean up name for username
		username := ""
		for _, c := range name {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				username += string(c)
			}
		}
		if len(username) >= 3 {
			return username
		}
	}

	if email != "" {
		// Use email prefix
		for i, c := range email {
			if c == '@' {
				return email[:i]
			}
		}
	}

	// Fallback
	b := make([]byte, 4)
	rand.Read(b)
	return fmt.Sprintf("%s_user_%x", provider, b)
}
