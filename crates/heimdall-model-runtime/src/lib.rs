//! Shared ONNX model runtime infrastructure for Heimdall.
//!
//! The crate owns everything that does not depend on which model is loaded:
//! Hugging Face asset download and cache-only lookup ([`source`]), ONNX Runtime
//! session management ([`session`]), and token window planning ([`windows`]).
//! Model-specific crates such as `heimdall-privacy-filter` own their asset
//! lists, tokenization contracts, and output decoding on top of it.

pub mod session;
pub mod source;
pub mod windows;

use std::result::Result as StdResult;
use std::sync::OnceLock;

use thiserror::Error as ThisError;

/// Result of the process-wide ONNX Runtime environment initialization.
///
/// ONNX Runtime allows one environment per process, so every model crate loads
/// sessions through this crate instead of initializing the environment itself.
static ORT_INIT_RESULT: OnceLock<StdResult<ort::environment::Environment, String>> =
    OnceLock::new();
static ORT_ENVIRONMENT_NAME: OnceLock<&str> = OnceLock::new();

#[small_ctor::ctor]
unsafe fn init_onnx_runtime() {
    let _ = ORT_ENVIRONMENT_NAME.set("heimdall-privacy-filter");
}

pub(crate) fn ort_environment() -> Result<&'static ort::environment::Environment> {
    let Some(&name) = ORT_ENVIRONMENT_NAME.get() else {
        return Err(Error::Onnx(
            "ONNX Runtime initialization did not run".to_string(),
        ));
    };
    // As with ort's former EnvironmentBuilder::commit, the constructor only
    // registers configuration. Native environment creation happens on first use.
    match ORT_INIT_RESULT.get_or_init(|| {
        ort::init()
            .with_name(name)
            .build()
            .map_err(|error| format!("creating the environment: {error}"))
    }) {
        Ok(environment) => Ok(environment),
        Err(error) => Err(Error::Onnx(error.clone())),
    }
}

/// Result type for model runtime operations.
pub type Result<T, E = Error> = StdResult<T, E>;

/// Errors returned by model download, session loading, and inference.
#[derive(Debug, ThisError)]
pub enum Error {
    /// Hugging Face cache/download operation failed during explicit setup.
    #[error("model setup failed: {message}")]
    Setup {
        /// What setup operation failed.
        message: String,
    },
    /// Cache-only lookup failed because an asset is not cached.
    #[error(
        "model is not ready: {asset} for {repository} revision {revision}; run `heimdall-sandbox setup`"
    )]
    NotReady {
        /// Asset file that was not found in the cache.
        asset: String,
        /// Hugging Face model repository.
        repository: String,
        /// Pinned model revision.
        revision: String,
    },
    /// ONNX Runtime session loading or inference failed.
    #[error("ONNX Runtime failed: {0}")]
    Onnx(String),
    /// ONNX model inputs/outputs do not match what the caller requires.
    #[error("model schema mismatch: {detail}")]
    Schema {
        /// Description of the schema mismatch.
        detail: String,
    },
    /// Caller-supplied input cannot be processed.
    #[error("invalid model input: {detail}")]
    InvalidInput {
        /// Description of the invalid input.
        detail: String,
    },
}
