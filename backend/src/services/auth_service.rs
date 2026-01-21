//! Authentication service for user registration, login, and JWT management.
//!
//! This module provides the core authentication functionality for BibShelf,
//! including password hashing, JWT token generation/validation, and user
//! registration/login flows.
//!
//! # Architecture
//!
//! The auth service acts as the business logic layer between the HTTP routes
//! and the database layer. It coordinates:
//! - Password hashing via bcrypt
//! - JWT token management via jsonwebtoken
//! - User creation and lookup via the db::users module
//!
//! # Security Considerations
//!
//! - Passwords are hashed using bcrypt with a cost factor of 12
//! - JWT tokens include user ID and expiration time
//! - Tokens expire after 7 days by default
//! - Password verification uses constant-time comparison (via bcrypt)
//!
//! # Example
//!
//! ```rust,ignore
//! use bibshelf_backend::services::auth_service::AuthService;
//!
//! let auth = AuthService::new(pool, config);
//!
//! // Register a new user
//! let response = auth.register(&CreateUserRequest {
//!     email: "user@example.com".to_string(),
//!     username: "johndoe".to_string(),
//!     password: "secure_password".to_string(),
//! }).await?;
//!
//! // Login an existing user
//! let response = auth.login(&LoginRequest {
//!     email: "user@example.com".to_string(),
//!     password: "secure_password".to_string(),
//! }).await?;
//! ```

use bcrypt::{hash, verify, DEFAULT_COST};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::db::users;
use crate::error::{AppError, AppResult};
use crate::models::{AuthResponse, CreateUserRequest, LoginRequest, User, UserResponse};

/// Cost factor for bcrypt hashing.
///
/// A cost of 12 provides a good balance between security and performance.
/// Each increment doubles the computation time. On modern hardware:
/// - Cost 10: ~100ms
/// - Cost 12: ~400ms
/// - Cost 14: ~1.6s
const BCRYPT_COST: u32 = 12;

/// Default JWT token expiration time in days.
const JWT_EXPIRATION_DAYS: i64 = 7;

/// JWT claims structure embedded in authentication tokens.
///
/// These claims are encoded into the JWT payload and can be extracted
/// when validating tokens.
///
/// # Fields
///
/// * `sub` - Subject: the user's UUID as a string
/// * `exp` - Expiration: Unix timestamp when the token expires
/// * `iat` - Issued At: Unix timestamp when the token was created
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// User ID (subject claim)
    pub sub: String,
    /// Expiration time as Unix timestamp
    pub exp: i64,
    /// Issued at time as Unix timestamp
    pub iat: i64,
}

impl Claims {
    /// Creates new JWT claims for a user.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The UUID of the user to create claims for
    ///
    /// # Returns
    ///
    /// A new `Claims` instance with the current time as `iat` and
    /// expiration set to `JWT_EXPIRATION_DAYS` from now.
    pub fn new(user_id: Uuid) -> Self {
        let now = Utc::now();
        let exp = now + Duration::days(JWT_EXPIRATION_DAYS);

        Claims {
            sub: user_id.to_string(),
            exp: exp.timestamp(),
            iat: now.timestamp(),
        }
    }

    /// Extracts the user ID from the claims.
    ///
    /// # Returns
    ///
    /// - `Ok(Uuid)` if the subject claim is a valid UUID
    /// - `Err(AppError)` if the subject claim cannot be parsed
    pub fn user_id(&self) -> AppResult<Uuid> {
        Uuid::parse_str(&self.sub).map_err(|_| {
            AppError::AuthenticationFailed("Invalid user ID in token".to_string())
        })
    }
}

/// Authentication service handling user registration, login, and JWT operations.
///
/// This service provides the main authentication functionality for the application.
/// It requires a database connection pool and configuration to operate.
///
/// # Thread Safety
///
/// `AuthService` is `Clone` and can be safely shared across threads.
/// It uses `Arc` internally for the database pool.
#[derive(Clone)]
pub struct AuthService {
    /// Database connection pool for user operations
    pool: PgPool,
    /// Application configuration containing JWT secret
    config: Config,
}

impl AuthService {
    /// Creates a new authentication service instance.
    ///
    /// # Arguments
    ///
    /// * `pool` - PostgreSQL connection pool
    /// * `config` - Application configuration with JWT secret
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let pool = PgPool::connect(&database_url).await?;
    /// let config = Config::from_env()?;
    /// let auth_service = AuthService::new(pool, config);
    /// ```
    pub fn new(pool: PgPool, config: Config) -> Self {
        Self { pool, config }
    }

    // =========================================================================
    // Password Operations
    // =========================================================================

    /// Hashes a plaintext password using bcrypt.
    ///
    /// Uses a cost factor of 12, which provides strong security while
    /// maintaining reasonable performance (~400ms on modern hardware).
    ///
    /// # Arguments
    ///
    /// * `password` - The plaintext password to hash
    ///
    /// # Returns
    ///
    /// - `Ok(String)` containing the bcrypt hash
    /// - `Err(AppError)` if hashing fails
    ///
    /// # Security
    ///
    /// - Never log or store the plaintext password
    /// - The returned hash includes the salt and cost factor
    /// - Each call produces a different hash due to random salt
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let hash = AuthService::hash_password("my_secure_password")?;
    /// // hash looks like: $2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4.G0h...
    /// ```
    pub fn hash_password(password: &str) -> AppResult<String> {
        hash(password, BCRYPT_COST).map_err(|e| {
            tracing::error!("Failed to hash password: {}", e);
            AppError::InternalError("Failed to process password".to_string())
        })
    }

    /// Verifies a plaintext password against a bcrypt hash.
    ///
    /// Uses constant-time comparison to prevent timing attacks.
    ///
    /// # Arguments
    ///
    /// * `password` - The plaintext password to verify
    /// * `hash` - The bcrypt hash to compare against
    ///
    /// # Returns
    ///
    /// - `Ok(true)` if the password matches the hash
    /// - `Ok(false)` if the password does not match
    /// - `Err(AppError)` if verification fails (invalid hash format, etc.)
    ///
    /// # Security
    ///
    /// - This function is resistant to timing attacks
    /// - Invalid hash formats will return an error, not false
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let hash = AuthService::hash_password("my_password")?;
    /// assert!(AuthService::verify_password("my_password", &hash)?);
    /// assert!(!AuthService::verify_password("wrong_password", &hash)?);
    /// ```
    pub fn verify_password(password: &str, hash: &str) -> AppResult<bool> {
        verify(password, hash).map_err(|e| {
            tracing::error!("Failed to verify password: {}", e);
            AppError::InternalError("Failed to verify password".to_string())
        })
    }

    // =========================================================================
    // JWT Operations
    // =========================================================================

    /// Generates a JWT token for a user.
    ///
    /// Creates a signed JWT containing the user's ID and expiration time.
    /// The token is signed using HS256 with the configured JWT secret.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The UUID of the user to generate a token for
    ///
    /// # Returns
    ///
    /// - `Ok(String)` containing the encoded JWT
    /// - `Err(AppError)` if token generation fails
    ///
    /// # Token Structure
    ///
    /// The generated token contains:
    /// - `sub`: User ID as string
    /// - `exp`: Expiration timestamp (7 days from now)
    /// - `iat`: Issued at timestamp
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let token = auth_service.generate_jwt(user.id)?;
    /// // Returns: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
    /// ```
    pub fn generate_jwt(&self, user_id: Uuid) -> AppResult<String> {
        let claims = Claims::new(user_id);
        let key = EncodingKey::from_secret(self.config.jwt_secret.as_bytes());

        encode(&Header::default(), &claims, &key).map_err(|e| {
            tracing::error!("Failed to generate JWT: {}", e);
            AppError::InternalError("Failed to generate authentication token".to_string())
        })
    }

    /// Validates a JWT token and extracts the claims.
    ///
    /// Verifies the token signature and checks that it hasn't expired.
    ///
    /// # Arguments
    ///
    /// * `token` - The JWT token string to validate
    ///
    /// # Returns
    ///
    /// - `Ok(TokenData<Claims>)` containing the validated claims
    /// - `Err(AppError)` if the token is invalid, expired, or malformed
    ///
    /// # Validation
    ///
    /// The following checks are performed:
    /// - Signature verification using the JWT secret
    /// - Expiration time check
    /// - Token structure validation
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let token_data = auth_service.validate_jwt(&token)?;
    /// let user_id = token_data.claims.user_id()?;
    /// ```
    pub fn validate_jwt(&self, token: &str) -> AppResult<TokenData<Claims>> {
        let key = DecodingKey::from_secret(self.config.jwt_secret.as_bytes());
        let validation = Validation::default();

        decode::<Claims>(token, &key, &validation).map_err(|e| {
            tracing::debug!("JWT validation failed: {}", e);
            AppError::AuthenticationFailed("Invalid or expired token".to_string())
        })
    }

    /// Extracts the user ID from a JWT token.
    ///
    /// Convenience method that validates the token and returns the user ID.
    ///
    /// # Arguments
    ///
    /// * `token` - The JWT token string
    ///
    /// # Returns
    ///
    /// - `Ok(Uuid)` containing the user's ID
    /// - `Err(AppError)` if the token is invalid or the user ID cannot be parsed
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let user_id = auth_service.get_user_id_from_token(&token)?;
    /// let user = users::get_user_by_id(&pool, user_id).await?;
    /// ```
    pub fn get_user_id_from_token(&self, token: &str) -> AppResult<Uuid> {
        let token_data = self.validate_jwt(token)?;
        token_data.claims.user_id()
    }

    // =========================================================================
    // Authentication Flows
    // =========================================================================

    /// Registers a new user account.
    ///
    /// Creates a new user with the provided credentials and returns
    /// an authentication response with the user details and JWT token.
    ///
    /// # Arguments
    ///
    /// * `request` - Registration request containing email, username, and password
    ///
    /// # Returns
    ///
    /// - `Ok(AuthResponse)` containing the new user and JWT token
    /// - `Err(AppError::ValidationError)` if email or username already exists
    /// - `Err(AppError)` for other failures
    ///
    /// # Flow
    ///
    /// 1. Validate that email is not already registered
    /// 2. Validate that username is not already taken
    /// 3. Hash the password using bcrypt
    /// 4. Create the user in the database
    /// 5. Generate a JWT token
    /// 6. Return the user and token
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let response = auth_service.register(&CreateUserRequest {
    ///     email: "researcher@university.edu".to_string(),
    ///     username: "dr_smith".to_string(),
    ///     password: "secure_password_123".to_string(),
    /// }).await?;
    ///
    /// println!("Welcome, {}!", response.user.username);
    /// // Store response.token for future authenticated requests
    /// ```
    pub async fn register(&self, request: &CreateUserRequest) -> AppResult<AuthResponse> {
        // Validate email format (basic check)
        if !request.email.contains('@') {
            return Err(AppError::ValidationError("Invalid email format".to_string()));
        }

        // Validate username length
        if request.username.len() < 3 {
            return Err(AppError::ValidationError(
                "Username must be at least 3 characters".to_string(),
            ));
        }

        // Validate password strength
        if request.password.len() < 8 {
            return Err(AppError::ValidationError(
                "Password must be at least 8 characters".to_string(),
            ));
        }

        // Check if email already exists
        if users::email_exists(&self.pool, &request.email).await? {
            return Err(AppError::ValidationError(
                "Email already registered".to_string(),
            ));
        }

        // Check if username already exists
        if users::username_exists(&self.pool, &request.username).await? {
            return Err(AppError::ValidationError(
                "Username already taken".to_string(),
            ));
        }

        // Hash the password
        let password_hash = Self::hash_password(&request.password)?;

        // Create the user
        let user = users::create_user(
            &self.pool,
            &request.email,
            &request.username,
            &password_hash,
        )
        .await?;

        // Generate JWT token
        let token = self.generate_jwt(user.id)?;

        Ok(AuthResponse {
            user: UserResponse::from(user),
            token,
        })
    }

    /// Authenticates a user and returns a new JWT token.
    ///
    /// Verifies the user's credentials and returns an authentication
    /// response with the user details and a fresh JWT token.
    ///
    /// # Arguments
    ///
    /// * `request` - Login request containing email and password
    ///
    /// # Returns
    ///
    /// - `Ok(AuthResponse)` containing the user and JWT token
    /// - `Err(AppError::AuthenticationFailed)` if credentials are invalid
    /// - `Err(AppError)` for other failures
    ///
    /// # Security
    ///
    /// - Returns the same error message for both "user not found" and
    ///   "wrong password" to prevent user enumeration
    /// - Uses constant-time password comparison
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let response = auth_service.login(&LoginRequest {
    ///     email: "user@example.com".to_string(),
    ///     password: "my_password".to_string(),
    /// }).await?;
    ///
    /// // Use response.token for subsequent API calls
    /// ```
    pub async fn login(&self, request: &LoginRequest) -> AppResult<AuthResponse> {
        // Find user by email
        let user = users::get_user_by_email(&self.pool, &request.email)
            .await?
            .ok_or_else(|| {
                // Use generic message to prevent user enumeration
                AppError::AuthenticationFailed("Invalid email or password".to_string())
            })?;

        // Verify password
        let is_valid = Self::verify_password(&request.password, &user.password_hash)?;
        if !is_valid {
            return Err(AppError::AuthenticationFailed(
                "Invalid email or password".to_string(),
            ));
        }

        // Generate JWT token
        let token = self.generate_jwt(user.id)?;

        Ok(AuthResponse {
            user: UserResponse::from(user),
            token,
        })
    }

    /// Retrieves the current user from a JWT token.
    ///
    /// Validates the token and fetches the full user record from the database.
    /// Useful for getting the authenticated user's details in protected routes.
    ///
    /// # Arguments
    ///
    /// * `token` - The JWT token from the Authorization header
    ///
    /// # Returns
    ///
    /// - `Ok(User)` containing the full user record
    /// - `Err(AppError::AuthenticationFailed)` if token is invalid
    /// - `Err(AppError::NotFound)` if user no longer exists
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let user = auth_service.get_current_user(&token).await?;
    /// println!("Logged in as: {}", user.username);
    /// ```
    pub async fn get_current_user(&self, token: &str) -> AppResult<User> {
        let user_id = self.get_user_id_from_token(token)?;

        users::get_user_by_id(&self.pool, user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("User not found".to_string()))
    }

    /// Changes a user's password.
    ///
    /// Verifies the current password before allowing the change.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The UUID of the user changing their password
    /// * `current_password` - The user's current password for verification
    /// * `new_password` - The new password to set
    ///
    /// # Returns
    ///
    /// - `Ok(())` if the password was changed successfully
    /// - `Err(AppError::AuthenticationFailed)` if current password is wrong
    /// - `Err(AppError::ValidationError)` if new password is too weak
    /// - `Err(AppError::NotFound)` if user doesn't exist
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// auth_service.change_password(
    ///     user.id,
    ///     "old_password",
    ///     "new_secure_password"
    /// ).await?;
    /// ```
    pub async fn change_password(
        &self,
        user_id: Uuid,
        current_password: &str,
        new_password: &str,
    ) -> AppResult<()> {
        // Validate new password strength
        if new_password.len() < 8 {
            return Err(AppError::ValidationError(
                "Password must be at least 8 characters".to_string(),
            ));
        }

        // Get current user
        let user = users::get_user_by_id(&self.pool, user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

        // Verify current password
        let is_valid = Self::verify_password(current_password, &user.password_hash)?;
        if !is_valid {
            return Err(AppError::AuthenticationFailed(
                "Current password is incorrect".to_string(),
            ));
        }

        // Hash new password
        let new_hash = Self::hash_password(new_password)?;

        // Update password in database
        users::update_password(&self.pool, user_id, &new_hash).await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_and_verify_password() {
        let password = "test_password_123";
        let hash = AuthService::hash_password(password).unwrap();

        // Hash should be different from password
        assert_ne!(hash, password);

        // Should verify correctly
        assert!(AuthService::verify_password(password, &hash).unwrap());

        // Wrong password should not verify
        assert!(!AuthService::verify_password("wrong_password", &hash).unwrap());
    }

    #[test]
    fn test_claims_creation() {
        let user_id = Uuid::new_v4();
        let claims = Claims::new(user_id);

        assert_eq!(claims.sub, user_id.to_string());
        assert!(claims.exp > claims.iat);
        assert!(claims.exp - claims.iat == JWT_EXPIRATION_DAYS * 24 * 60 * 60);
    }

    #[test]
    fn test_claims_user_id_extraction() {
        let user_id = Uuid::new_v4();
        let claims = Claims::new(user_id);

        let extracted = claims.user_id().unwrap();
        assert_eq!(extracted, user_id);
    }

    #[test]
    fn test_claims_invalid_user_id() {
        let claims = Claims {
            sub: "not-a-uuid".to_string(),
            exp: 0,
            iat: 0,
        };

        assert!(claims.user_id().is_err());
    }
}
