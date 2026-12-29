// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:App
// SPDX-License-Identifier: Apache-2.0

//! Auth token verification for App.
//!
//! Re-exports the shared types from the sentin8-auth-client SDK and provides
//! thin wrappers matching the original App call sites (taking `&AppConfig` + `&HeaderMap`).

use axum::http::{HeaderMap, StatusCode};

use crate::config::AppConfig;

pub use sentin8::auth::client::AuthContext;

/// Verify the Bearer token and return the auth context.
pub async fn verify_token(
    config: &AppConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.auth_client, headers).await
}

/// Certificate-first authentication with a bearer fallback (auth DESIGN
/// §4.3f). An enrolled platform workload presents its Acme client
/// certificate in the TLS handshake; the TLS layer CA-verifies it and
/// injects `X-Sentin8-Client-Cert-Subject` (client-supplied copies are
/// stripped), and the boot-loaded registry map is the authorization
/// record. Bearer tokens remain the fallback for user/delegated callers.
pub async fn verify_cert_or_token(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &AppConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    match sentin8::auth::client::resolve_workload_identity(registry, headers).await? {
        Some(identity) => {
            let mut a = AuthContext::from_workload(identity, None);
            a.claims.iss = config.sentin8_auth_issuer.clone();
            Ok(a)
        }
        None => verify_token(config, headers).await,
    }
}

/// Require any of the given scopes (platform admins bypass).
pub async fn require_any_scope(
    config: &AppConfig,
    headers: &HeaderMap,
    scopes: &[&str],
) -> Result<AuthContext, (StatusCode, String)> {
    let a = verify_token(config, headers).await?;
    a.require_any_scope(scopes)?;
    Ok(a)
}
