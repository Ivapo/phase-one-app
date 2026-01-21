//! Authentication HTTP route handlers.
//!
//! This module provides the HTTP endpoints for user authentication,
//! including registration, login, and fetching the current user's profile.
//!
//! # Endpoints
//!
//! | Method | Path           | Description                    | Auth Required |
//! |--------|----------------|--------------------------------|---------------|
//! | POST   | /auth/register | Create a new user account      | No            |
//! | POST   | /auth/login    | Authenticate and get JWT token | No            |
//! | GET    | /auth/me       | Get current user's profile     | Yes           |
//! | POST   | /auth/logout   | Logout (client-side operation) | No            |
//!
//! # Authentication
//!
//! Protected endpoints require a valid JWT token in the Authorization header:
//!
//! ```text
//! Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
//! ```
//!
//! # Example Responses
//!
//! ## Successful Registration/Login
//!
//! ```json
//! {
//!   "user": {
//!     "id": "550e8400-e29b-41d4-a716-446655440000",
//!     "email": "user@example.com",
//!     "username": "johndoe",
//!     "created_at": "2024-01-15T10:30:00Z"
//!   },
//!   "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
//! }
//! ```

use axum::{extract::State, http::StatusCode, Json};
use serde_json::json;
use std::sync::Arc;

use crate::{
    error::AppResult,
    middleware::auth::AuthUser,
    models::{AuthResponse, CreateUserRequest, LoginRequest, UserResponse},
    services::auth_service::AuthService,
    state::AppState,
};

/// Registers a new user account.
///
/// Creates a new user with the provided credentials and returns an
/// authentication response containing the user details and a JWT token.
///
/// # Request Body
///
/// ```json
/// {
///   "email": "user@example.com",
///   "username": "johndoe",
///   "password": "secure_password_123"
/// }
/// ```
///
/// # Response
///
/// - `201 Created` - User created successfully, returns `AuthResponse`
/// - `400 Bad Request` - Validation error (email format, password too short, etc.)
/// - `400 Bad Request` - Email or username already exists
///
/// # Validation Rules
///
/// - Email must contain '@'
/// - Username must be at least 3 characters
/// - Password must be at least 8 characters
///
/// # Example
///
/// ```bash
/// curl -X POST http://localhost:8000/auth/register \
///   -H "Content-Type: application/json" \
///   -d '{"email": "user@example.com", "username": "johndoe", "password": "secure123"}'
/// ```
pub async fn register(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateUserRequest>,
) -> AppResult<(StatusCode, Json<AuthResponse>)> {
    tracing::info!("Registration attempt for email: {}", payload.email);

    // Create auth service using the shared state
    let auth_service = AuthService::new(state.db.clone(), state.config.clone());

    // Perform registration
    let response = auth_service.register(&payload).await?;

    tracing::info!("User registered successfully: {}", response.user.id);

    Ok((StatusCode::CREATED, Json(response)))
}

/// Authenticates a user and returns a JWT token.
///
/// Verifies the user's credentials and returns an authentication response
/// containing the user details and a fresh JWT token.
///
/// # Request Body
///
/// ```json
/// {
///   "email": "user@example.com",
///   "password": "secure_password_123"
/// }
/// ```
///
/// # Response
///
/// - `200 OK` - Authentication successful, returns `AuthResponse`
/// - `401 Unauthorized` - Invalid email or password
///
/// # Security
///
/// The same error message is returned for both "user not found" and
/// "wrong password" to prevent user enumeration attacks.
///
/// # Example
///
/// ```bash
/// curl -X POST http://localhost:8000/auth/login \
///   -H "Content-Type: application/json" \
///   -d '{"email": "user@example.com", "password": "secure123"}'
/// ```
pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<LoginRequest>,
) -> AppResult<Json<AuthResponse>> {
    tracing::info!("Login attempt for email: {}", payload.email);

    // Create auth service using the shared state
    let auth_service = AuthService::new(state.db.clone(), state.config.clone());

    // Perform login
    let response = auth_service.login(&payload).await?;

    tracing::info!("User logged in successfully: {}", response.user.id);

    Ok(Json(response))
}

/// Returns the currently authenticated user's profile.
///
/// This endpoint requires authentication via JWT token. The token must be
/// provided in the Authorization header using the Bearer scheme.
///
/// # Authorization
///
/// ```text
/// Authorization: Bearer <jwt_token>
/// ```
///
/// # Response
///
/// - `200 OK` - Returns `UserResponse` with user details
/// - `401 Unauthorized` - Missing or invalid token
/// - `404 Not Found` - User no longer exists
///
/// # Example
///
/// ```bash
/// curl http://localhost:8000/auth/me \
///   -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
/// ```
pub async fn me(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> AppResult<Json<UserResponse>> {
    tracing::debug!("Fetching profile for user: {}", auth.user_id);

    // Get the full user from the database using the user_id from the JWT token
    let user = crate::db::users::get_user_by_id(&state.db, auth.user_id)
        .await?
        .ok_or_else(|| crate::error::AppError::NotFound("User not found".to_string()))?;

    Ok(Json(UserResponse::from(user)))
}

/// Logs out the current user.
///
/// Since we use stateless JWT tokens, logout is primarily a client-side
/// operation where the client discards their token. This endpoint exists
/// for API completeness and could be extended to:
///
/// - Add the token to a blocklist (for token revocation)
/// - Log the logout event for auditing
/// - Clear any server-side session data (if implemented)
///
/// # Response
///
/// - `200 OK` - Returns success message
///
/// # Example
///
/// ```bash
/// curl -X POST http://localhost:8000/auth/logout \
///   -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
/// ```
pub async fn logout() -> AppResult<Json<serde_json::Value>> {
    // With stateless JWTs, logout is handled client-side by discarding the token.
    // This endpoint exists for API completeness and future extensibility.
    //
    // Future improvements could include:
    // - Token blocklist for immediate revocation
    // - Audit logging
    // - Clearing refresh tokens (if implemented)

    tracing::debug!("Logout request received");

    Ok(Json(json!({
        "message": "Logged out successfully"
    })))
}
