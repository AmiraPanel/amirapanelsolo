use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Application-level error type.
///
/// Each variant maps to an HTTP status code and a user-facing message.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden")]
    Forbidden,

    #[error("not found")]
    NotFound,

    /// A 404 that says what is missing and what to do about it.
    #[error("not found: {0}")]
    NotFoundMsg(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("conflict: {0}")]
    Conflict(String),

    /// Busy for the moment (409): another operation holds the stack, the
    /// website or the port claims. Static panel texts only, so no tenant
    /// text can pass for it.
    #[error("conflict: {0}")]
    Busy(&'static str),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("system command failed: {0}")]
    SystemCommand(String),

    #[error("I/O error: {0}")]
    Io(String),

    /// A service the request needs is not available right now (503); the
    /// text is for the user — no paths, no other account's names.
    #[error("unavailable: {0}")]
    Unavailable(String),

    /// Refused while a switch between the web servers runs (423).
    #[error("locked: {0}")]
    Locked(String),

    /// Too many tries; the text says how long to wait (429).
    #[error("too many requests: {0}")]
    TooManyRequests(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".to_owned()),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden".to_owned()),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_owned()),
            Self::NotFoundMsg(msg) => (StatusCode::NOT_FOUND, msg.clone()),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg.clone()),
            Self::Busy(msg) => (StatusCode::CONFLICT, (*msg).to_owned()),
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_owned(),
                )
            }
            Self::Database(err) => {
                tracing::error!(error = %err, "database error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_owned(),
                )
            }
            Self::Validation(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg.clone()),
            Self::Unavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg.clone()),
            Self::Locked(msg) => (StatusCode::LOCKED, msg.clone()),
            Self::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg.clone()),
            Self::SystemCommand(msg) => {
                tracing::error!(error = %msg, "system command error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "system command failed".to_owned(),
                )
            }
            Self::Io(msg) => {
                // The client only ever sees the opaque "I/O error", so this is
                // the ONLY record of what actually failed. Construct
                // `AppError::Io` with the path and the underlying errno text
                // (see services::files::sudo_realpath,
                // services::backups::sudo_canonicalize) — an unqualified
                // "Permission denied" here cannot be traced to its cause.
                tracing::warn!(error = %msg, "I/O error returned to client");
                (StatusCode::INTERNAL_SERVER_ERROR, "I/O error".to_owned())
            }
        };

        let body = json!({ "error": message });

        (status, axum::Json(body)).into_response()
    }
}
