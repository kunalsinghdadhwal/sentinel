package config

import (
	"os"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"
)

// OAuthConfig holds OAuth configuration for all providers
type OAuthConfig struct {
	Google *oauth2.Config
	GitHub *oauth2.Config
}

// NewOAuthConfig creates OAuth configuration from environment variables
func NewOAuthConfig(baseURL string) *OAuthConfig {
	config := &OAuthConfig{}

	// Google OAuth
	googleClientID := os.Getenv("GOOGLE_CLIENT_ID")
	googleClientSecret := os.Getenv("GOOGLE_CLIENT_SECRET")
	if googleClientID != "" && googleClientSecret != "" {
		config.Google = &oauth2.Config{
			ClientID:     googleClientID,
			ClientSecret: googleClientSecret,
			RedirectURL:  baseURL + "/auth/google/callback",
			Scopes: []string{
				"https://www.googleapis.com/auth/userinfo.email",
				"https://www.googleapis.com/auth/userinfo.profile",
			},
			Endpoint: google.Endpoint,
		}
	}

	// GitHub OAuth
	githubClientID := os.Getenv("GITHUB_CLIENT_ID")
	githubClientSecret := os.Getenv("GITHUB_CLIENT_SECRET")
	if githubClientID != "" && githubClientSecret != "" {
		config.GitHub = &oauth2.Config{
			ClientID:     githubClientID,
			ClientSecret: githubClientSecret,
			RedirectURL:  baseURL + "/auth/github/callback",
			Scopes: []string{
				"user:email",
				"read:user",
			},
			Endpoint: github.Endpoint,
		}
	}

	return config
}

// IsGoogleEnabled returns true if Google OAuth is configured
func (c *OAuthConfig) IsGoogleEnabled() bool {
	return c.Google != nil
}

// IsGitHubEnabled returns true if GitHub OAuth is configured
func (c *OAuthConfig) IsGitHubEnabled() bool {
	return c.GitHub != nil
}

// IsEnabled returns true if any OAuth provider is enabled
func (c *OAuthConfig) IsEnabled() bool {
	return c.IsGoogleEnabled() || c.IsGitHubEnabled()
}
