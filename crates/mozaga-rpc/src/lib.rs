//! JSON-RPC server, node API types and a local client.

pub mod api;
pub mod client;
pub mod config;
pub mod limit;
pub mod net;
pub mod server;

pub use client::{ClientError, RpcClient};
pub use config::{ConfigError, RpcConfig};
pub use server::{Health, RpcError, RpcHandler, router, serve, serve_listener};

/// Hex param to exactly `N` bytes.
pub fn hex_array<const N: usize>(s: &str) -> Result<[u8; N], RpcError> {
    let v = hex::decode(s).map_err(|_| RpcError::invalid_params("invalid hex"))?;
    v.try_into()
        .map_err(|_| RpcError::invalid_params(format!("expected {N} bytes")))
}

/// Parses method params; failures map to `INVALID_PARAMS`.
pub fn params<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, RpcError> {
    serde_json::from_value(v).map_err(|e| RpcError::invalid_params(e.to_string()))
}

#[cfg(test)]
mod tests;
