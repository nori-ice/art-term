//! Independent Android operator AEAD; never exposes vault plaintext through IPC.
use crate::runtime_hosts::RuntimeHosts;
use art_term_core::{
    openab::{
        api::{AdminClient, ApiError},
        profiles::HostStore,
    },
    secret::{CredentialCipher, CredentialContext, Secret, SecretError},
};
use std::sync::Arc;
use tauri::{AppHandle, Manager};

struct AndroidOperator(AppHandle);
impl CredentialCipher for AndroidOperator {
    fn seal(&self, secret: &Secret, context: &CredentialContext) -> Result<Vec<u8>, SecretError> {
        self.0
            .state::<tauri_plugin_mobile_vault::Vault<tauri::Wry>>()
            .operator_seal(&context.authenticated_bytes(), secret.expose().as_bytes())
            .map_err(|_| SecretError::Storage)
    }
    fn unseal(&self, data: &[u8], context: &CredentialContext) -> Result<Secret, SecretError> {
        let plain = self
            .0
            .state::<tauri_plugin_mobile_vault::Vault<tauri::Wry>>()
            .operator_unseal(&context.authenticated_bytes(), data)
            .map_err(|_| SecretError::Storage)?;
        let value = std::str::from_utf8(&plain).map_err(|_| SecretError::Storage)?;
        Secret::new(value.to_owned()).map_err(|_| SecretError::Storage)
    }
}

#[cfg(all(debug_assertions, feature = "openab-fixture"))]
fn fixture_ca(root: &std::path::Path) -> Result<Option<Vec<u8>>, ApiError> {
    let path = root.join("openab-fixture-ca.der");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(ApiError::Storage),
        Ok(_) => art_term_core::openab::fixture_ca::load(&path).map(Some),
    }
}

pub fn initialize(app: &AppHandle) -> RuntimeHosts {
    let root = app
        .state::<tauri_plugin_mobile_vault::Vault<tauri::Wry>>()
        .operator_root()
        .map_err(|_| ApiError::Storage);
    #[cfg(all(debug_assertions, feature = "openab-fixture"))]
    let fixture_ca = root
        .as_ref()
        .map_err(|_| ApiError::Storage)
        .and_then(|root| fixture_ca(root));
    #[cfg(all(debug_assertions, feature = "openab-fixture"))]
    let admin = match &fixture_ca {
        Ok(Some(ca)) => AdminClient::fixture_ca(ca),
        Ok(None) => AdminClient::new(),
        Err(_) => Err(ApiError::Storage),
    };
    #[cfg(not(all(debug_assertions, feature = "openab-fixture")))]
    let admin = AdminClient::new();
    let store = root.and_then(|root| {
        HostStore::load(
            root.join("connections.toml"),
            Arc::new(AndroidOperator(app.clone())),
        )
    });
    RuntimeHosts {
        store,
        admin,
        #[cfg(all(debug_assertions, feature = "openab-fixture"))]
        fixture_ca,
    }
}
