# 🔐 Simple IAM Demo - Identity & Access Management System

A beginner-friendly, production-ready **Identity and Access Management (IAM)** web application built with **Go**, demonstrating core security concepts relevant to identity platforms like BalkanID, Okta, Auth0, and other enterprise identity solutions.

## 📋 Project Overview

This full-stack application showcases essential IAM capabilities:
- **User Authentication**: Secure login/registration with JWT tokens
- **Authorization**: Role-Based Access Control (RBAC) with user and admin roles
- **Security**: Industry-standard bcrypt password hashing, HttpOnly cookies
- **Access Governance**: Admin dashboard for user management
- **Integration APIs**: Mock endpoints simulating client tenant setup (SSO, SCIM, etc.)

Built as a learning project to demonstrate skills relevant to **Full-Stack Engineering Intern** roles at identity security companies.

---

## 🌟 Key Features

### Core IAM Capabilities
- ✅ **User Registration**: Create accounts with username, password, and role
- ✅ **User Login**: Authenticate with credentials and receive JWT token
- ✅ **Protected Dashboard**: Personalized user interface accessible only after authentication
- ✅ **Role-Based Access Control**: Different permissions for "user" vs "admin" roles
- ✅ **Admin Panel**: View and manage all users (admin-only feature)
- ✅ **Integration API**: Simulate client tenant setup with API key validation
- ✅ **Session Management**: 24-hour JWT sessions with automatic expiration
- ✅ **Logout**: Secure session termination

### Security Features
- 🔒 **Bcrypt Password Hashing**: Cost factor 12 for secure password storage
- 🔒 **JWT Authentication**: Stateless, scalable session management
- 🔒 **HttpOnly Cookies**: XSS attack prevention
- 🔒 **Input Validation**: Prevent injection attacks and bad data
- 🔒 **Error Handling**: Graceful failures without leaking sensitive info
- 🔒 **Logging**: Audit trail of authentication events

---

## 🏗️ Project Structure

```
iam-demo/
├── main.go                 # Entry point, server setup, routes
├── models/
│   └── user.go             # User model with GORM (ID, Username, Password, Role)
├── handlers/
│   └── auth.go             # Authentication handlers (register, login, dashboard)
├── middleware/
│   └── auth.go             # JWT authentication middleware
├── templates/
│   ├── login.html          # Login page
│   ├── register.html       # Registration page
│   └── dashboard.html      # Protected dashboard with user info
├── go.mod                  # Go module dependencies
├── users.db                # SQLite database (auto-created on first run)
└── README.md               # This file
```

---

## 🛠️ Tech Stack

| Component | Technology | Purpose |
|-----------|-----------|---------|
| **Backend** | Go 1.20+ | High-performance, concurrent server |
| **Web Framework** | [Gin](https://github.com/gin-gonic/gin) | Fast HTTP routing and middleware |
| **Database** | SQLite (via GORM) | File-based database (zero setup) |
| **ORM** | [GORM](https://gorm.io/) | Type-safe database operations |
| **Authentication** | [golang-jwt/jwt](https://github.com/golang-jwt/jwt) | JWT token generation and validation |
| **Password Hashing** | [bcrypt](https://pkg.go.dev/golang.org/x/crypto/bcrypt) | Secure password hashing |
| **Frontend** | HTML Templates | Server-side rendered pages (no JS frameworks) |

---

## 🚀 Getting Started

### Prerequisites
- **Go 1.20 or higher** ([Download](https://go.dev/dl/))
- **Git** (optional, for cloning)
- A modern web browser
- Terminal/Command Line access

### Installation Steps

1. **Clone or Download the Project**
   ```bash
   git clone <your-repo-url>
   cd iam-demo
   ```

2. **Install Dependencies**
   ```bash
   go mod tidy
   ```
   This downloads all required packages (Gin, GORM, JWT, bcrypt, etc.)

3. **Run the Application**
   ```bash
   go run main.go
   ```
   
   You should see output like:
   ```
   ============================================================
   🔐 Simple IAM Demo - Identity & Access Management System
   ============================================================
   
   📋 Project Overview:
      This is a full-stack IAM demo showcasing authentication,
      authorization, and role-based access control (RBAC).
   
   🔗 Access Points:
      • Home/Login:    http://localhost:8080/login
      • Register:      http://localhost:8080/register
      • Dashboard:     http://localhost:8080/dashboard (requires auth)
   
   Server starting on http://localhost:8080
   ```

4. **Open Your Browser**
   Navigate to: **http://localhost:8080**

---

## 🎯 How to Use

### 1️⃣ Register a New Account
1. Go to http://localhost:8080/register
2. Enter a username (3-50 characters)
3. Enter a password (minimum 6 characters)
4. Select a role:
   - **User**: Standard access (view own dashboard)
   - **Admin**: Full access (view dashboard + user management panel)
5. Click **Register**

### 2️⃣ Login
1. Go to http://localhost:8080/login (or click "Login here" after registration)
2. Enter your username and password
3. Click **Login**
4. You'll be redirected to your protected dashboard

### 3️⃣ Explore the Dashboard
- **All Users**: See personalized welcome message, role badge, session info
- **Admin Users**: See additional "Admin Panel" section with:
  - Full list of all registered users
  - User IDs, usernames, roles, and registration timestamps
  - API integration examples

### 4️⃣ Test API Endpoints (Optional)

**Get All Users (Admin Only)**
```bash
# First, get your JWT token from browser cookies or extract from login
curl -X GET http://localhost:8080/api/users \
  -H "Authorization: Bearer YOUR_JWT_TOKEN_HERE"
```

**Integration Setup (Requires Authentication + API Key)**
```bash
curl -X POST http://localhost:8080/integrate \
  -H "Authorization: Bearer YOUR_JWT_TOKEN_HERE" \
  -H "X-API-Key: demo-api-key-12345"
```

### 5️⃣ Logout
Click the **Logout** button in the navbar to end your session.

---

## 🎓 Learning Objectives & IAM Concepts

This project demonstrates key skills for an **Identity Security Engineer**:

### 1. **Authentication** (Who are you?)
- User registration with secure credential storage
- Login flow with credential validation
- JWT tokens for stateless authentication
- Cookie-based session management

### 2. **Authorization** (What can you do?)
- Role-Based Access Control (RBAC)
- Middleware for route protection
- Admin-only endpoints and features
- Context-based permission checks

### 3. **User Provisioning & Lifecycle**
- Account creation (onboarding)
- User data storage and retrieval
- Role assignment during registration
- Session management (login/logout)

### 4. **Access Governance**
- Admin visibility into all user accounts
- User listing and monitoring
- Role management capabilities
- Audit logging of authentication events

### 5. **Security Best Practices**
- Password hashing (bcrypt, never plain text)
- Token expiration (24-hour sessions)
- HttpOnly cookies (XSS protection)
- Input validation (prevent injection)
- Generic error messages (prevent enumeration)

### 6. **Integration & APIs**
- RESTful API design for programmatic access
- API key validation for external integrations
- Mock client tenant setup (SSO, SCIM concepts)
- JSON responses for automation

---

## 🔒 Security Considerations

### Production-Ready Enhancements
For a real-world deployment, add:

1. **Environment Variables**: Store JWT secret, DB credentials securely
   ```go
   jwtSecret := os.Getenv("JWT_SECRET")
   ```

2. **HTTPS/TLS**: Enable SSL certificates for encrypted communication
   ```go
   router.RunTLS(":443", "cert.pem", "key.pem")
   ```

3. **Database**: Use PostgreSQL/MySQL instead of SQLite
   ```go
   dsn := "user:pass@tcp(127.0.0.1:3306)/iam_db"
   db, _ := gorm.Open(mysql.Open(dsn), &gorm.Config{})
   ```

4. **Rate Limiting**: Prevent brute-force attacks
   ```go
   import "github.com/ulule/limiter/v3"
   ```

5. **Multi-Factor Authentication (MFA)**: Add TOTP support
6. **Password Policies**: Enforce complexity, expiration, reuse rules
7. **Audit Logging**: Store authentication events in database
8. **CORS Configuration**: Control cross-origin access
9. **Refresh Tokens**: Implement token rotation for longer sessions

---

## 🌐 Relevance to BalkanID / Identity Security Companies

This project aligns with typical internship tasks at identity platforms:

| Feature | Real-World Equivalent |
|---------|----------------------|
| User Registration | **User Onboarding** flows in identity platforms |
| JWT Authentication | **Single Sign-On (SSO)** token exchange |
| RBAC | **Access Policies** and permission management |
| Admin Dashboard | **Access Governance** and user monitoring |
| Integration API | **Client Tenant Setup** for SaaS customers |
| Bcrypt Hashing | **Credential Security** standards (OWASP) |
| Session Management | **Identity Lifecycle** management |

### Skills Demonstrated
- ✅ Backend development (Go/Gin)
- ✅ Database modeling (GORM/SQL)
- ✅ RESTful API design
- ✅ Security fundamentals (auth/authz)
- ✅ Full-stack integration (HTML templates)
- ✅ Identity concepts (IAM, RBAC, tokens)
- ✅ Code organization (modular architecture)
- ✅ Documentation (this README!)

---

## 🧪 Testing the Application

### Manual Testing Checklist
- [ ] Register a "user" account → Login → View dashboard
- [ ] Register an "admin" account → Login → View admin panel
- [ ] Try invalid login credentials → See error message
- [ ] Try accessing `/dashboard` without login → Redirect to login
- [ ] Logout → Try accessing dashboard → Redirect to login
- [ ] Register duplicate username → See error message
- [ ] Test API endpoint with admin account
- [ ] Test API endpoint with user account → See 403 Forbidden

### Using cURL for API Testing
```bash
# 1. Register an admin
curl -X POST http://localhost:8080/register \
  -d "username=testadmin&password=password123&role=admin"

# 2. Login (extract JWT from Set-Cookie header)
curl -X POST http://localhost:8080/login \
  -d "username=testadmin&password=password123" \
  -c cookies.txt -v

# 3. Call API with cookie
curl -X GET http://localhost:8080/api/users \
  -b cookies.txt
```

---

## 📂 Database Schema

**Users Table** (auto-created by GORM)
```sql
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,  -- bcrypt hashed
    role TEXT DEFAULT 'user',
    created_at DATETIME,
    updated_at DATETIME,
    deleted_at DATETIME      -- soft delete support
);
```

View database:
```bash
sqlite3 users.db "SELECT id, username, role, created_at FROM users;"
```

---

## 🛠️ Troubleshooting

### Port Already in Use
```bash
# Change port in main.go:
const ServerPort = "8081"  // or any free port
```

### Module Import Errors
```bash
go mod tidy
go clean -modcache
go mod download
```

### Database Locked
```bash
# Stop the server and delete database
rm users.db
# Restart to recreate fresh database
go run main.go
```

---

## 🚀 Future Enhancements

Potential improvements for learning/portfolio:
1. **Email Verification**: Send confirmation emails during registration
2. **Password Reset**: "Forgot password" flow with secure tokens
3. **OAuth 2.0**: Integrate Google/GitHub social login
4. **SCIM API**: User provisioning protocol for enterprise
5. **SAML Support**: Enterprise SSO integration
6. **Activity Logs**: Track user actions for compliance
7. **API Keys Management**: Let users generate API keys
8. **Docker Support**: Containerize the application
9. **Unit Tests**: Add test coverage for handlers
10. **Frontend Framework**: Migrate to React/Vue for SPA

---

## 📚 Additional Resources

- [JWT.io](https://jwt.io/) - Learn about JSON Web Tokens
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [NIST Digital Identity Guidelines](https://pages.nist.gov/800-63-3/)
- [OAuth 2.0 Simplified](https://aaronparecki.com/oauth-2-simplified/)
- [GORM Documentation](https://gorm.io/docs/)
- [Gin Web Framework](https://gin-gonic.com/docs/)

---

## 📄 License

This project is open-source and available under the MIT License. Feel free to use it for learning, portfolios, or as a foundation for larger projects.

---

## 👨‍💻 Author

Created as a demonstration of full-stack IAM development skills for internship applications in identity security and access management.

**Key Technologies**: Go, Gin, GORM, JWT, bcrypt, SQLite, HTML/CSS

---

## 🤝 Contributing

This is an educational project, but improvements are welcome! Feel free to:
- Report bugs or security issues
- Suggest new IAM features
- Submit pull requests
- Use as a learning resource

---

## ⭐ Project Highlights

Perfect for portfolios and interviews because it demonstrates:
- **Security-first mindset**: Proper hashing, tokens, validation
- **Clean architecture**: Modular code with handlers, middleware, models
- **Full-stack capability**: Backend (Go) + Frontend (HTML) + Database (SQLite)
- **Real-world relevance**: Aligns with actual IAM platform features
- **Production awareness**: Comments about scaling, HTTPS, env vars
- **Documentation**: This comprehensive README shows communication skills

---

**Ready to explore identity security? Start the server and create your first user! 🚀**

```bash
go run main.go
# Open http://localhost:8080 in your browser
```
