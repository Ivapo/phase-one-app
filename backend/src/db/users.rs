//! Database operations for user management.
//!
//! This module provides all database queries related to user accounts,
//! including creation, retrieval, updating, and deletion of users.
//!
//! # Security Notes
//!
//! - Passwords should be hashed before being passed to `create_user` or `update_password`.
//!   The hashing is handled by the auth service layer, not this module.
//! - User deletion cascades to all related data (bib_entries, pdfs) due to foreign key constraints.
//!
//! # Example
//!
//! ```rust,ignore
//! use bibshelf_backend::db::users;
//!
//! // Create a new user (password should already be hashed)
//! let user = users::create_user(&pool, "user@example.com", "johndoe", &hashed_password).await?;
//!
//! // Find user for login
//! if let Some(user) = users::get_user_by_email(&pool, "user@example.com").await? {
//!     // Verify password in auth service...
//! }
//! ```

use sqlx::PgPool;
use uuid::Uuid;
use crate::models::User;
use crate::error::AppResult;

/// Creates a new user in the database.
///
/// This function inserts a new user record with the provided credentials.
/// The password must be hashed before calling this function - password hashing
/// is handled by the auth service layer.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `email` - User's email address (must be unique)
/// * `username` - User's display name (must be unique)
/// * `password_hash` - Pre-hashed password (use bcrypt in auth service)
///
/// # Returns
///
/// Returns the newly created `User` with all fields populated, including
/// the generated `id`, `created_at`, and `updated_at` timestamps.
///
/// # Errors
///
/// Returns `AppError::Database` if:
/// - Email already exists (unique constraint violation)
/// - Username already exists (unique constraint violation)
/// - Database connection fails
///
/// # Example
///
/// ```rust,ignore
/// let user = create_user(
///     &pool,
///     "researcher@university.edu",
///     "dr_smith",
///     "$2b$12$..." // bcrypt hash
/// ).await?;
/// println!("Created user with ID: {}", user.id);
/// ```
pub async fn create_user(
    pool: &PgPool,
    email: &str,
    username: &str,
    password_hash: &str,
) -> AppResult<User> {
    let user = sqlx::query_as::<_, User>(
        r#"
        INSERT INTO users (email, username, password_hash)
        VALUES ($1, $2, $3)
        RETURNING id, email, username, password_hash, created_at, updated_at
        "#,
    )
    .bind(email)
    .bind(username)
    .bind(password_hash)
    .fetch_one(pool)
    .await?;

    Ok(user)
}

/// Retrieves a user by their email address.
///
/// This is the primary method for looking up users during login.
/// The returned user includes the password hash for verification
/// by the auth service.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `email` - Email address to search for (case-sensitive)
///
/// # Returns
///
/// - `Ok(Some(User))` if a user with the email exists
/// - `Ok(None)` if no user is found with that email
///
/// # Errors
///
/// Returns `AppError::Database` if the database query fails.
///
/// # Example
///
/// ```rust,ignore
/// match get_user_by_email(&pool, "user@example.com").await? {
///     Some(user) => {
///         // Verify password against user.password_hash
///     }
///     None => {
///         // User not found - return authentication error
///     }
/// }
/// ```
pub async fn get_user_by_email(pool: &PgPool, email: &str) -> AppResult<Option<User>> {
    let user = sqlx::query_as::<_, User>(
        r#"
        SELECT id, email, username, password_hash, created_at, updated_at
        FROM users
        WHERE email = $1
        "#,
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

/// Retrieves a user by their unique ID.
///
/// Used for fetching user details after authentication (e.g., from JWT claims)
/// or for displaying user information.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `id` - User's UUID
///
/// # Returns
///
/// - `Ok(Some(User))` if the user exists
/// - `Ok(None)` if no user is found with that ID
///
/// # Errors
///
/// Returns `AppError::Database` if the database query fails.
///
/// # Example
///
/// ```rust,ignore
/// // After extracting user_id from JWT token
/// let user_id = Uuid::parse_str(&claims.sub)?;
/// if let Some(user) = get_user_by_id(&pool, user_id).await? {
///     println!("Welcome back, {}!", user.username);
/// }
/// ```
pub async fn get_user_by_id(pool: &PgPool, id: Uuid) -> AppResult<Option<User>> {
    let user = sqlx::query_as::<_, User>(
        r#"
        SELECT id, email, username, password_hash, created_at, updated_at
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

/// Updates a user's profile information.
///
/// Allows partial updates - only the provided fields will be changed.
/// Pass `None` for fields that should remain unchanged.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `id` - User's UUID
/// * `email` - New email address, or `None` to keep current
/// * `username` - New username, or `None` to keep current
///
/// # Returns
///
/// - `Ok(Some(User))` with the updated user if found and updated
/// - `Ok(None)` if no user exists with that ID
///
/// # Errors
///
/// Returns `AppError::Database` if:
/// - New email conflicts with existing user (unique constraint)
/// - New username conflicts with existing user (unique constraint)
/// - Database connection fails
///
/// # Example
///
/// ```rust,ignore
/// // Update only the username
/// let updated = update_user(&pool, user_id, None, Some("new_username")).await?;
///
/// // Update both email and username
/// let updated = update_user(
///     &pool,
///     user_id,
///     Some("new@email.com"),
///     Some("new_username")
/// ).await?;
/// ```
pub async fn update_user(
    pool: &PgPool,
    id: Uuid,
    email: Option<&str>,
    username: Option<&str>,
) -> AppResult<Option<User>> {
    let user = sqlx::query_as::<_, User>(
        r#"
        UPDATE users
        SET
            email = COALESCE($2, email),
            username = COALESCE($3, username),
            updated_at = CURRENT_TIMESTAMP
        WHERE id = $1
        RETURNING id, email, username, password_hash, created_at, updated_at
        "#,
    )
    .bind(id)
    .bind(email)
    .bind(username)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}

/// Updates a user's password.
///
/// The password must be hashed before calling this function.
/// This is typically called after verifying the user's current password
/// in the auth service.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `id` - User's UUID
/// * `password_hash` - New pre-hashed password (use bcrypt in auth service)
///
/// # Returns
///
/// - `Ok(true)` if the password was updated successfully
/// - `Ok(false)` if no user exists with that ID
///
/// # Errors
///
/// Returns `AppError::Database` if the database query fails.
///
/// # Security
///
/// Always verify the user's current password before allowing a password change.
/// The auth service should handle this verification.
///
/// # Example
///
/// ```rust,ignore
/// // In auth service, after verifying current password:
/// let new_hash = hash_password(&new_password)?;
/// let updated = update_password(&pool, user_id, &new_hash).await?;
/// if updated {
///     // Password changed successfully
/// }
/// ```
pub async fn update_password(
    pool: &PgPool,
    id: Uuid,
    password_hash: &str,
) -> AppResult<bool> {
    let result = sqlx::query(
        r#"
        UPDATE users
        SET password_hash = $2, updated_at = CURRENT_TIMESTAMP
        WHERE id = $1
        "#,
    )
    .bind(id)
    .bind(password_hash)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() > 0)
}

/// Permanently deletes a user and all associated data.
///
/// This is a hard delete that cascades to all related records due to
/// foreign key constraints with `ON DELETE CASCADE`:
/// - All user's bib_entries will be deleted
/// - All user's PDFs will be deleted
/// - All user's search cache entries will be deleted
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `id` - User's UUID
///
/// # Returns
///
/// - `Ok(true)` if the user was deleted
/// - `Ok(false)` if no user exists with that ID
///
/// # Errors
///
/// Returns `AppError::Database` if the database query fails.
///
/// # Warning
///
/// This action is irreversible. Consider implementing a soft-delete
/// mechanism or confirmation flow in the application layer.
///
/// # Example
///
/// ```rust,ignore
/// // Ensure user confirms deletion in UI before calling
/// if delete_user(&pool, user_id).await? {
///     println!("User and all associated data deleted");
/// }
/// ```
pub async fn delete_user(pool: &PgPool, id: Uuid) -> AppResult<bool> {
    let result = sqlx::query(
        r#"
        DELETE FROM users
        WHERE id = $1
        "#,
    )
    .bind(id)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() > 0)
}

/// Checks if an email address is already registered.
///
/// Use this before creating a user to provide a better error message,
/// or to validate email availability during registration form input.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `email` - Email address to check
///
/// # Returns
///
/// - `Ok(true)` if the email is already taken
/// - `Ok(false)` if the email is available
///
/// # Errors
///
/// Returns `AppError::Database` if the database query fails.
///
/// # Example
///
/// ```rust,ignore
/// if email_exists(&pool, &request.email).await? {
///     return Err(AppError::ValidationError("Email already registered".into()));
/// }
/// ```
pub async fn email_exists(pool: &PgPool, email: &str) -> AppResult<bool> {
    let result = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)
        "#,
    )
    .bind(email)
    .fetch_one(pool)
    .await?;

    Ok(result)
}

/// Checks if a username is already taken.
///
/// Use this before creating a user to provide a better error message,
/// or to validate username availability during registration form input.
///
/// # Arguments
///
/// * `pool` - Database connection pool
/// * `username` - Username to check
///
/// # Returns
///
/// - `Ok(true)` if the username is already taken
/// - `Ok(false)` if the username is available
///
/// # Errors
///
/// Returns `AppError::Database` if the database query fails.
///
/// # Example
///
/// ```rust,ignore
/// if username_exists(&pool, &request.username).await? {
///     return Err(AppError::ValidationError("Username already taken".into()));
/// }
/// ```
pub async fn username_exists(pool: &PgPool, username: &str) -> AppResult<bool> {
    let result = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)
        "#,
    )
    .bind(username)
    .fetch_one(pool)
    .await?;

    Ok(result)
}
