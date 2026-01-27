package middleware

import (
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// JWTClaims must match the structure in handlers package
type JWTClaims struct {
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// AuthMiddleware creates JWT authentication middleware
// This implements stateless authentication - the token itself contains all needed info
// Benefits:
// - No server-side session storage required (scalable)
// - Works across distributed systems
// - Can be validated without database lookups
func AuthMiddleware(jwtSecret []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Try to get token from cookie first (web browser flow)
		tokenString, err := c.Cookie("token")
		
		// If not in cookie, check Authorization header (API flow)
		if err != nil {
			authHeader := c.GetHeader("Authorization")
			if authHeader == "" {
				log.Printf("Authentication required - no token provided")
				c.Redirect(http.StatusSeeOther, "/login?error=auth_required")
				c.Abort()
				return
			}
			
			// Extract token from "Bearer <token>" format
			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || parts[0] != "Bearer" {
				log.Printf("Invalid Authorization header format")
				c.JSON(http.StatusUnauthorized, gin.H{
					"error": "Invalid authorization header format. Use: Bearer <token>",
				})
				c.Abort()
				return
			}
			tokenString = parts[1]
		}

		// Parse and validate JWT token
		token, err := jwt.ParseWithClaims(tokenString, &JWTClaims{}, func(token *jwt.Token) (interface{}, error) {
			// Verify signing method to prevent algorithm substitution attacks
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				log.Printf("Unexpected signing method: %v", token.Header["alg"])
				return nil, jwt.ErrSignatureInvalid
			}
			return jwtSecret, nil
		})

		if err != nil {
			log.Printf("JWT validation error: %v", err)
			
			// Check if it's a web request (has cookie) or API request
			if _, cookieErr := c.Cookie("token"); cookieErr == nil {
				// Web request - redirect to login
				c.Redirect(http.StatusSeeOther, "/login?error=session_expired")
			} else {
				// API request - return JSON error
				c.JSON(http.StatusUnauthorized, gin.H{
					"error": "Invalid or expired token",
				})
			}
			c.Abort()
			return
		}

		// Extract claims from token
		claims, ok := token.Claims.(*JWTClaims)
		if !ok || !token.Valid {
			log.Printf("Invalid token claims")
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid token",
			})
			c.Abort()
			return
		}

		// Set user info in context for use by handlers
		// This makes identity and role available throughout the request lifecycle
		c.Set("user_id", claims.UserID)
		c.Set("username", claims.Username)
		c.Set("role", claims.Role)
		
		log.Printf("Authenticated request: user=%s, role=%s, path=%s", claims.Username, claims.Role, c.Request.URL.Path)
		
		// Continue to next handler
		c.Next()
	}
}

// AdminOnly middleware ensures only admin users can access certain endpoints
// This demonstrates layered authorization (authentication + role check)
func AdminOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		role := c.GetString("role")
		if role != "admin" {
			log.Printf("Access denied: user %s attempted to access admin endpoint", c.GetString("username"))
			c.JSON(http.StatusForbidden, gin.H{
				"error": "Access denied. This endpoint requires admin privileges.",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}
