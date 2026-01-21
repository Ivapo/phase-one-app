// Validation utilities: Input validation and sanitization
//
// Responsibilities:
// - Validate email addresses
// - Validate BibTeX entry structure
// - Validate file types and sizes
// - Sanitize strings to prevent injection attacks

use crate::error::{AppError, AppResult};

pub fn validate_email(email: &str) -> AppResult<()> {
    // TODO: Implement email validation
    // Consider using the `email_address` crate
    Ok(())
}

pub fn validate_pdf_filename(filename: &str) -> AppResult<()> {
    // TODO: Validate PDF filename
    if !filename.ends_with(".pdf") {
        return Err(AppError::ValidationError("File must be a PDF".to_string()));
    }
    Ok(())
}
