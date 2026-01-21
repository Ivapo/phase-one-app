//! Authentication middleware and extractors for protected routes.
//!
//! This module provides Axum extractors for authenticating requests using JWT tokens.
//! It allows route handlers to easily require authentication by adding the `AuthUser`
//! extractor to their parameters.
//!
//! # Architecture
//!
//! Instead of traditional middleware, Axum uses extractors for authentication.
//! This approach provides better type safety and makes it explicit which routes
//! require authentication.
//!
//! # Usage
//!
//! ```rust,ignore
//! use crate::middleware::auth::AuthUser;
//!
//! // This route requires authentication
//! async fn protected_route(auth: AuthUser) -> impl IntoResponse {
//!     format!("Hello, user {}!", auth.user_id)
//! }
//!
//! // This route is public
//! async fn public_route() -> impl IntoResponse {
//!     "Hello, anonymous!"
//! }
//! ```
//!
//! # Token Format
//!
//! The middleware expects JWT tokens in the `Authorization` header using the
//! Bearer scheme:
//!
//! ```text
//! Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
//! ```

use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{decode, DecodingKey, Validation};
use serde_json::json;
use uuid::Uuid;

use crate::config::Config;
use crate::services::auth_service::Claims;

/// Bearer token prefix that must appear before the JWT.
const BEARER_PREFIX: &str = "Bearer ";

/// Authenticated user information extracted from a valid JWT token.
///
/// This struct is an Axum extractor that can be used in route handlers
/// to require authentication. If the JWT is missing or invalid, the
/// request will be rejected with a 401 Unauthorized response.
///
/// # Fields
///
/// * `user_id` - The UUID of the authenticated user
/// * `claims` - The full JWT claims, including expiration time
///
/// # Example
///
/// ```rust,ignore
/// use crate::middleware::auth::AuthUser;
///
/// async fn get_my_profile(
///     auth: AuthUser,
///     State(state): State<AppState>,
/// ) -> impl IntoResponse {
///     // auth.user_id contains the authenticated user's ID
///     let user = users::get_user_by_id(&state.db, auth.user_id).await?;
///     Json(user)
/// }
/// ```
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// The authenticated user's UUID
    pub user_id: Uuid,
    /// Full JWT claims including expiration
    pub claims: Claims,
}

/// Authentication error returned when JWT validation fails.
///
/// This error type implements `IntoResponse` to provide consistent
/// JSON error responses for authentication failures.
#[derive(Debug)]
pub enum AuthError {
    /// No Authorization header was provided
    MissingToken,
    /// The Authorization header doesn't use Bearer scheme
    InvalidTokenFormat,
    /// The JWT token is invalid, expired, or malformed
    InvalidToken(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            AuthError::MissingToken => (
                StatusCode::UNAUTHORIZED,
                "Missing authentication token".to_string(),
            ),
            AuthError::InvalidTokenFormat => (
                StatusCode::UNAUTHORIZED,
                "Invalid token format. Use: Bearer <token>".to_string(),
            ),
            AuthError::InvalidToken(msg) => (StatusCode::UNAUTHORIZED, msg),
        };

        let body = Json(json!({
            "error": message,
            "status": status.as_u16()
        }));

        (status, body).into_response()
    }
}

/// Extracts and validates JWT authentication from incoming requests.
///
/// This implementation allows `AuthUser` to be used as an Axum extractor.
/// When added to a route handler, it will automatically:
///
/// 1. Extract the `Authorization` header
/// 2. Verify it uses the Bearer scheme
/// 3. Validate the JWT signature and expiration
/// 4. Extract the user ID from the token claims
///
/// If any step fails, the request is rejected with a 401 Unauthorized response.
///
/// # Type Parameters
///
/// * `S` - The application state type (must contain `Config`)
///
/// # Extracting State
///
/// This extractor needs access to the JWT secret from the application config.
/// It extracts `Config` from the request extensions, which must be set up
/// in the application router.
impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Extract the Authorization header
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(AuthError::MissingToken)?;

        // Verify Bearer scheme and extract token
        let token = auth_header
            .strip_prefix(BEARER_PREFIX)
            .ok_or(AuthError::InvalidTokenFormat)?;

        // Get config from request extensions
        // This requires the config to be added as a layer/extension to the router
        let config = parts
            .extensions
            .get::<Config>()
            .ok_or_else(|| AuthError::InvalidToken("Server configuration error".to_string()))?;

        // Validate JWT directly without needing a database connection
        let key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        let validation = Validation::default();

        let token_data = decode::<Claims>(token, &key, &validation)
            .map_err(|e| AuthError::InvalidToken(format!("Invalid or expired token: {}", e)))?;

        let user_id = token_data
            .claims
            .user_id()
            .map_err(|e| AuthError::InvalidToken(e.to_string()))?;

        Ok(AuthUser {
            user_id,
            claims: token_data.claims,
        })
    }
}

/// Optional authentication extractor.
///
/// Unlike `AuthUser`, this extractor doesn't reject requests without valid tokens.
/// Instead, it returns `None` for unauthenticated requests and `Some(AuthUser)`
/// for authenticated ones.
///
/// # Use Cases
///
/// - Routes that behave differently for authenticated vs anonymous users
/// - Public routes that can optionally personalize content for logged-in users
///
/// # Example
///
/// ```rust,ignore
/// use crate::middleware::auth::OptionalAuthUser;
///
/// async fn homepage(auth: OptionalAuthUser) -> impl IntoResponse {
///     match auth.0 {
///         Some(user) => format!("Welcome back, user {}!", user.user_id),
///         None => "Welcome, guest!".to_string(),
///     }
/// }
/// ```
#[derive(Debug, Clone)]
pub struct OptionalAuthUser(pub Option<AuthUser>);

impl<S> FromRequestParts<S> for OptionalAuthUser
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Try to extract AuthUser, but don't fail if it doesn't work
        let auth_user = AuthUser::from_request_parts(parts, state).await.ok();
        Ok(OptionalAuthUser(auth_user))
    }
}

/// Extracts a JWT token from the Authorization header without validating it.
///
/// This is a lower-level extractor useful when you need the raw token string,
/// for example when passing it to another service or for logging purposes.
///
/// # Warning
///
/// This extractor does NOT validate the token. For protected routes,
/// always use `AuthUser` instead.
#[derive(Debug, Clone)]
pub struct BearerToken(pub String);

impl<S> FromRequestParts<S> for BearerToken
where
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(AuthError::MissingToken)?;

        let token = auth_header
            .strip_prefix(BEARER_PREFIX)
            .ok_or(AuthError::InvalidTokenFormat)?;

        Ok(BearerToken(token.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bearer_prefix() {
        let header = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
        let token = header.strip_prefix(BEARER_PREFIX);
        assert_eq!(token, Some("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    }

    #[test]
    fn test_invalid_bearer_prefix() {
        let header = "Basic dXNlcjpwYXNz";
        let token = header.strip_prefix(BEARER_PREFIX);
        assert_eq!(token, None);
    }
}
