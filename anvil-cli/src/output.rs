//! Command output: what a finished command writes plus its verdict exit code.
//!
//! JSON and human formatting happen inside the command modules; this type
//! only carries the finished text so `main` stays free of formatting logic.

/// Exit code of a completed command whose verdict is success.
pub const EXIT_OK: u8 = 0;
/// Exit code of a completed command whose input parsed but failed a
/// validation verdict (`tx validate` with an error layer).
pub const EXIT_VALIDATION_FAILED: u8 = 3;

/// Everything one command invocation writes.
#[derive(Debug)]
pub struct Output {
    /// Payload written to standard output (always non-empty for success).
    pub stdout: String,
    /// Side channel written to standard error; empty means write nothing.
    /// Used by `tx edit` for the invalidation report.
    pub stderr: String,
    /// Verdict exit code of the completed command.
    pub exit_code: u8,
}

impl Output {
    /// A successful output with nothing on standard error.
    pub fn stdout_only(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            exit_code: EXIT_OK,
        }
    }

    /// A completed output with an explicit verdict exit code.
    pub fn with_verdict(stdout: String, stderr: String, exit_code: u8) -> Self {
        Self {
            stdout,
            stderr,
            exit_code,
        }
    }
}

/// Serializes a report struct as pretty JSON with a trailing newline.
///
/// This is the JSON contract of the CLI: report structs serialize as they
/// are, with money already emitted as integer satoshis by the library side.
pub fn json<T: serde::Serialize>(report: &T) -> Result<String, crate::error::CliError> {
    let mut text = serde_json::to_string_pretty(report).map_err(crate::error::CliError::data)?;
    text.push('\n');
    Ok(text)
}
