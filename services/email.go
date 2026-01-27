package services

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/resend/resend-go/v2"
)

// EmailService handles email sending operations using Resend
type EmailService struct {
	client  *resend.Client
	from    string
	baseURL string
	enabled bool
}

// NewEmailService creates a new email service from environment variables
func NewEmailService() *EmailService {
	apiKey := os.Getenv("RESEND_API_KEY")

	service := &EmailService{
		from:    getEnvDefault("EMAIL_FROM", "IAM Demo <noreply@iam-demo.local>"),
		baseURL: getEnvDefault("APP_BASE_URL", "http://localhost:8080"),
		enabled: apiKey != "",
	}

	if service.enabled {
		service.client = resend.NewClient(apiKey)
		log.Println("Email service enabled with Resend")
	} else {
		log.Println("Email service disabled - RESEND_API_KEY not configured")
	}

	return service
}

func getEnvDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// IsEnabled returns whether the email service is enabled
func (s *EmailService) IsEnabled() bool {
	return s.enabled
}

// SendEmail sends a basic email using Resend
func (s *EmailService) SendEmail(to, subject, htmlBody string) error {
	if !s.enabled {
		log.Printf("Email service disabled. Would send to %s: %s", to, subject)
		return nil
	}

	params := &resend.SendEmailRequest{
		From:    s.from,
		To:      []string{to},
		Subject: subject,
		Html:    htmlBody,
	}

	_, err := s.client.Emails.Send(params)
	if err != nil {
		log.Printf("Failed to send email to %s: %v", to, err)
		return err
	}

	log.Printf("Email sent successfully to %s: %s", to, subject)
	return nil
}

// SendEmailWithContext sends an email with context support
func (s *EmailService) SendEmailWithContext(ctx context.Context, to, subject, htmlBody string) error {
	if !s.enabled {
		log.Printf("Email service disabled. Would send to %s: %s", to, subject)
		return nil
	}

	params := &resend.SendEmailRequest{
		From:    s.from,
		To:      []string{to},
		Subject: subject,
		Html:    htmlBody,
	}

	_, err := s.client.Emails.SendWithContext(ctx, params)
	if err != nil {
		log.Printf("Failed to send email to %s: %v", to, err)
		return err
	}

	log.Printf("Email sent successfully to %s: %s", to, subject)
	return nil
}

// SendVerificationEmail sends an email verification link
func (s *EmailService) SendVerificationEmail(to, token string) error {
	verifyURL := fmt.Sprintf("%s/verify-email?token=%s", s.baseURL, token)

	subject := "Verify Your Email - IAM Demo"
	body := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .button { display: inline-block; padding: 12px 24px; background-color: #667eea; color: white; text-decoration: none; border-radius: 5px; }
        .footer { margin-top: 30px; font-size: 12px; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Verify Your Email</h1>
        <p>Welcome to IAM Demo! Please click the button below to verify your email address:</p>
        <p><a href="%s" class="button">Verify Email</a></p>
        <p>Or copy and paste this link into your browser:</p>
        <p><code>%s</code></p>
        <p>This link will expire in 24 hours.</p>
        <div class="footer">
            <p>If you didn't create an account, you can safely ignore this email.</p>
        </div>
    </div>
</body>
</html>
`, verifyURL, verifyURL)

	return s.SendEmail(to, subject, body)
}

// SendPasswordResetEmail sends a password reset link
func (s *EmailService) SendPasswordResetEmail(to, token string) error {
	resetURL := fmt.Sprintf("%s/reset-password?token=%s", s.baseURL, token)

	subject := "Reset Your Password - IAM Demo"
	body := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .button { display: inline-block; padding: 12px 24px; background-color: #667eea; color: white; text-decoration: none; border-radius: 5px; }
        .footer { margin-top: 30px; font-size: 12px; color: #666; }
        .warning { color: #e53e3e; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Reset Your Password</h1>
        <p>You requested to reset your password. Click the button below to set a new password:</p>
        <p><a href="%s" class="button">Reset Password</a></p>
        <p>Or copy and paste this link into your browser:</p>
        <p><code>%s</code></p>
        <p>This link will expire in 1 hour.</p>
        <p class="warning"><strong>If you didn't request this, please ignore this email or contact support if you're concerned.</strong></p>
        <div class="footer">
            <p>For security reasons, this link can only be used once.</p>
        </div>
    </div>
</body>
</html>
`, resetURL, resetURL)

	return s.SendEmail(to, subject, body)
}

// SendMFABackupCodesEmail sends MFA backup codes to user
func (s *EmailService) SendMFABackupCodesEmail(to string, backupCodes []string) error {
	subject := "Your MFA Backup Codes - IAM Demo"

	codesHTML := ""
	for _, code := range backupCodes {
		codesHTML += fmt.Sprintf("<li><code>%s</code></li>", code)
	}

	body := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .codes { background-color: #f7fafc; padding: 20px; border-radius: 5px; }
        .codes ul { list-style: none; padding: 0; }
        .codes li { padding: 5px 0; font-family: monospace; font-size: 16px; }
        .warning { color: #e53e3e; background-color: #fed7d7; padding: 15px; border-radius: 5px; }
        .footer { margin-top: 30px; font-size: 12px; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Your MFA Backup Codes</h1>
        <p>You've enabled two-factor authentication. Save these backup codes in a secure location:</p>
        <div class="codes">
            <ul>%s</ul>
        </div>
        <div class="warning">
            <p><strong>Important:</strong></p>
            <ul>
                <li>Each code can only be used once</li>
                <li>Store these codes securely - they won't be shown again</li>
                <li>Use these codes if you lose access to your authenticator app</li>
            </ul>
        </div>
        <div class="footer">
            <p>If you didn't enable MFA, please contact support immediately.</p>
        </div>
    </div>
</body>
</html>
`, codesHTML)

	return s.SendEmail(to, subject, body)
}

// SendAccountDeactivatedEmail notifies user of account deactivation
func (s *EmailService) SendAccountDeactivatedEmail(to string) error {
	subject := "Account Deactivated - IAM Demo"
	body := `
<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .footer { margin-top: 30px; font-size: 12px; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Account Deactivated</h1>
        <p>Your IAM Demo account has been deactivated by an administrator.</p>
        <p>If you believe this was done in error, please contact support.</p>
        <div class="footer">
            <p>This is an automated message from IAM Demo.</p>
        </div>
    </div>
</body>
</html>
`
	return s.SendEmail(to, subject, body)
}

// SendWelcomeEmail sends a welcome email to new users
func (s *EmailService) SendWelcomeEmail(to, username string) error {
	subject := "Welcome to IAM Demo!"
	body := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .button { display: inline-block; padding: 12px 24px; background-color: #667eea; color: white; text-decoration: none; border-radius: 5px; }
        .footer { margin-top: 30px; font-size: 12px; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Welcome to IAM Demo, %s!</h1>
        <p>Thank you for creating an account. You're now part of our identity and access management demo platform.</p>
        <p><a href="%s/dashboard" class="button">Go to Dashboard</a></p>
        <div class="footer">
            <p>If you have any questions, feel free to explore our documentation.</p>
        </div>
    </div>
</body>
</html>
`, username, s.baseURL)

	return s.SendEmail(to, subject, body)
}
