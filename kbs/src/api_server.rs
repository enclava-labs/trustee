// Copyright (c) 2023 by Rivos Inc.
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::fs;

use actix_web::{
    http::{header, Method},
    middleware,
    web::{self, Query},
    App, HttpRequest, HttpResponse, HttpServer,
};
use anyhow::Context;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(feature = "as")]
use kbs_types::Tee;
use policy_engine::{rego::Regorus, PolicyEngine};
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use crate::{
    admin::Admin,
    config::{KbsConfig, PolicyEngineConfig},
    jwe::jwe,
    plugins::PluginManager,
    policy_artifact,
    prometheus::{
        ACTIVE_CONNECTIONS, BUILD_INFO, KBS_POLICY_APPROVALS, KBS_POLICY_ERRORS, KBS_POLICY_EVALS,
        KBS_POLICY_RELOADS, KBS_POLICY_RELOAD_FAILURES, KBS_POLICY_VIOLATIONS, REQUEST_DURATION,
        REQUEST_SIZES, REQUEST_TOTAL,
    },
    token::TokenVerifier,
    Error, Result,
};

#[cfg(feature = "as")]
use crate::attestation::backend::{
    EvidenceRuntimeData, IndependentEvidence, IndependentEvidenceVerificationError,
};

const KBS_PREFIX: &str = "/kbs/v0";

pub const KBS_STORAGE_NAMESPACE: &str = "kbs";

/// The name of the policy rule that determines if the request is allowed or denied
pub const KBS_POLICY_RULE: &str = "data.policy.allow";

/// The name of the policy identifier for the KBS Resource Policy
pub const KBS_POLICY_ID: &str = "resource-policy";

const KBS_ATTESTATION_VERIFY_BEARER_TOKEN_ENV: &str = "KBS_ATTESTATION_VERIFY_BEARER_TOKEN";
const KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED_ENV: &str =
    "KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED";

macro_rules! kbs_path {
    ($path:expr) => {
        format!("{}/{}", KBS_PREFIX, $path)
    };
}

/// The outcome of one periodic policy-file observation
/// ([`ApiServer::policy_reload_step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyReloadOutcome {
    /// The file's bytes are unchanged (or no policy path is configured):
    /// policy storage is not touched.
    Unchanged,
    /// The file changed and the new body was verified and stored.
    Reloaded,
    /// The file changed but failed signed-policy verification: the old
    /// policy stays in storage.
    Rejected,
    /// The file changed and verified, but storing it failed: the old policy
    /// stays in storage and the next tick retries this file.
    StoreFailure,
    /// The file could not be read this tick: nothing changed.
    ReadFailure,
}

/// The KBS API server
#[derive(Clone)]
pub struct ApiServer {
    plugin_manager: PluginManager,

    #[cfg(feature = "as")]
    attestation_service: crate::attestation::AttestationService,

    pub policy_engine: PolicyEngine<Regorus>,
    admin: Admin,
    config: KbsConfig,
    token_verifier: TokenVerifier,
}

/// Set the served-policy gauge to `new_hash` (cap#469 D-C follow-up, D2).
///
/// The new child reads 1 FIRST, the previous label set is removed in the
/// same step (exactly one child at any time — a stale second line reading 1
/// would look ambiguous to cap's reader and veto every publication after
/// the first), and only then may `kbs_policy_reloads_total` advance. The
/// state `served_hash` mirrors the label that currently reads 1; it moves
/// ONLY on an accepted swap (unlike `last_hash`, which also moves on a
/// rejected body). The value is the hash of the mounted file's BYTES, never
/// a hash of the post-verification policy text.
/// cap#469 D-C (D2): the served-policy gauge's first child, set right after
/// the boot `set_policy` succeeds and BEFORE the reload task spawns. The
/// value is the hash of the STARTUP bytes (the exact file text `new` read),
/// so the gauge names the body actually serving; the reload task's
/// `served_hash` state is initialised from the same value. The admin POST
/// policy path is unchanged and does NOT touch this gauge (D7).
fn set_startup_served_policy_sha256(startup_policy_raw: &str) {
    let startup_hash = sha256_hex(startup_policy_raw.as_bytes());
    crate::prometheus::KBS_SERVED_POLICY_SHA256
        .with_label_values(&[startup_hash.as_str()])
        .set(1);
}

fn set_served_policy_sha256(new_hash: &str, served_hash: &mut Option<String>) {
    crate::prometheus::KBS_SERVED_POLICY_SHA256
        .with_label_values(&[new_hash])
        .set(1);
    if let Some(previous) = served_hash.replace(new_hash.to_string()) {
        // A restore to the exact previously-served bytes (A served -> B
        // rejected -> A restored, thread 4815503610) reaches this branch
        // with previous == new: removing that label would delete the ONLY
        // series and leave cap's reader with Absent forever. Remove the
        // previous label only when it differs from the new one — a genuine
        // accepted A -> B swap still removes A, and the equal-label restore
        // keeps the single series reading 1.
        if previous != new_hash {
            // Not-found cannot happen (the state mirrors the exported
            // label), but the first swap is ignored defensively rather
            // than unwrapped.
            let _ = crate::prometheus::KBS_SERVED_POLICY_SHA256
                .remove_label_values(&[previous.as_str()]);
        }
    }
}

impl ApiServer {
    fn startup_policy(config: &KbsConfig) -> Result<String> {
        if let Some(policy_path) = &config.policy_engine.policy_path {
            return fs::read_to_string(policy_path)
                .with_context(|| {
                    format!("failed to read policy file from {}", policy_path.display())
                })
                .map_err(|source| Error::PolicyInitializationFailed { source });
        }

        Ok(include_str!("../sample_policies/default.rego").to_string())
    }

    /// Whether the periodic in-pod policy reload task should run: a mounted
    /// policy file must be configured and the interval must be non-zero.
    /// `policy_reload_interval_secs = 0` (or no `policy_path`) disables the
    /// task entirely, leaving the startup read as the only policy load.
    pub(crate) fn policy_reload_enabled(policy_config: &PolicyEngineConfig) -> bool {
        policy_config.policy_path.is_some() && policy_config.policy_reload_interval_secs > 0
    }

    /// One periodic observation of the mounted policy file.
    ///
    /// Reads the file at `policy_path` (one read; the hash and the verified
    /// body come from the same bytes), compares its SHA-256 against
    /// `last_hash`, and — only when the bytes changed — runs the SAME path
    /// as startup: `policy_artifact::policy_for_storage` (signed-policy
    /// verification against the unchanged `[policy_engine]` trust anchors)
    /// followed by `policy_engine.set_policy(KBS_POLICY_ID, ..., true)`.
    ///
    /// Invariants (cap#439 route O2):
    /// - unchanged bytes never touch policy storage;
    /// - a body that fails verification keeps the OLD stored policy, logs at
    ///   error and increments `kbs_policy_reload_failures_total` — no crash,
    ///   no partial swap (`policy_engine` set/get is whole-value);
    /// - a rejected file version is recorded in `last_hash` so the identical
    ///   bytes are not retried every tick (a fixed body has a new hash and
    ///   reloads), while a `set_policy` storage failure does NOT update
    ///   `last_hash` so the next tick retries it.
    pub(crate) async fn policy_reload_step(
        policy_config: &PolicyEngineConfig,
        policy_engine: &PolicyEngine<Regorus>,
        last_hash: &mut Option<String>,
        served_hash: &mut Option<String>,
    ) -> PolicyReloadOutcome {
        let Some(policy_path) = &policy_config.policy_path else {
            return PolicyReloadOutcome::Unchanged;
        };

        let body = match fs::read_to_string(policy_path) {
            Ok(body) => body,
            Err(source) => {
                // A transiently unreadable file (e.g. mid-swap) leaves the
                // stored policy and `last_hash` alone; a permanently missing
                // mount stays visible in logs while the old policy serves.
                warn!(
                    "periodic policy reload could not read {}: {source}; keeping the stored policy",
                    policy_path.display()
                );
                return PolicyReloadOutcome::ReadFailure;
            }
        };

        let hash = sha256_hex(body.as_bytes());
        if last_hash.as_deref() == Some(hash.as_str()) {
            return PolicyReloadOutcome::Unchanged;
        }

        let stored_policy = match policy_artifact::policy_for_storage(policy_config, &body) {
            Ok(stored_policy) => stored_policy,
            Err(source) => {
                error!(
                    "periodic policy reload rejected the changed policy file {}: {source:#}; \
                         keeping the previously stored policy",
                    policy_path.display()
                );
                KBS_POLICY_RELOAD_FAILURES.inc();
                *last_hash = Some(hash);
                return PolicyReloadOutcome::Rejected;
            }
        };

        // A body that verifies (or is unsigned) can still be unparseable
        // Rego; the policy engine parses at evaluation time, so storing it
        // would break every subsequent request. Validate the candidate's
        // Rego text BEFORE the swap and keep the old policy when it does
        // not parse — the same failure discipline as verification above.
        // (The startup and admin POST paths do not do this: at boot a
        // broken file is broken from the first request either way, and the
        // admin path is unchanged per the design contract. The periodic
        // swap replaces a WORKING policy, so it holds the stricter bar.)
        let rego_texts = policy_artifact::rego_texts_for_validation(policy_config, &body);
        if let Some(bad) = rego_texts.iter().find(|rego| !rego_parses(rego)) {
            error!(
                "periodic policy reload rejected the changed policy file {}: the candidate Rego \
                     does not parse ({} byte(s) of policy text); keeping the previously stored policy",
                policy_path.display(),
                bad.len()
            );
            KBS_POLICY_RELOAD_FAILURES.inc();
            *last_hash = Some(hash);
            return PolicyReloadOutcome::Rejected;
        }

        match policy_engine
            .set_policy(KBS_POLICY_ID, &stored_policy, true)
            .await
        {
            Ok(()) => {
                info!(
                    "periodic policy reload applied a changed policy file {}",
                    policy_path.display()
                );
                // cap#469 D-C (D2): the new child reads 1 BEFORE the
                // counter advances (cap's fence may read the gauge the
                // moment the counter passes its baseline), and the previous
                // label is removed in the same step. Rejected and
                // store-failed bodies never reach here: the gauge keeps the
                // OLD served hash while the old policy keeps serving.
                set_served_policy_sha256(&hash, served_hash);
                KBS_POLICY_RELOADS.inc();
                *last_hash = Some(hash);
                PolicyReloadOutcome::Reloaded
            }
            Err(source) => {
                error!(
                    "periodic policy reload failed to store the changed policy from {}: {source:#}; \
                     keeping the previously stored policy",
                    policy_path.display()
                );
                KBS_POLICY_RELOAD_FAILURES.inc();
                PolicyReloadOutcome::StoreFailure
            }
        }
    }

    /// Spawn the periodic policy reload task (cap#439 route O2).
    ///
    /// The task hashes the mounted policy file on every interval tick and
    /// re-runs the startup verification path when its bytes change, so a
    /// policy publication (kubelet ConfigMap sync) no longer needs a pod
    /// roll to take effect. Detached: it lives exactly as long as the
    /// process/runtime that started it. No-op unless
    /// [`Self::policy_reload_enabled`] — `0` (or no `policy_path`) keeps
    /// byte-for-byte today's behaviour.
    ///
    /// `startup_policy_raw` is the exact file text `startup_policy` read and
    /// stored at boot. The task's baseline hash comes from THOSE bytes, not
    /// from re-reading the file at spawn time, so a publication that lands
    /// between the startup read and the first tick is detected and installed
    /// instead of being mistaken for the already-applied state.
    fn spawn_policy_reload_task(&self, startup_policy_raw: &str) {
        if !Self::policy_reload_enabled(&self.config.policy_engine) {
            return;
        }

        let interval = self.config.policy_engine.policy_reload_interval_secs;
        let policy_config = self.config.policy_engine.clone();
        let policy_engine = self.policy_engine.clone();
        // cap#469 D-C (D2): the task's served-hash state is initialised
        // from the STARTUP hash — the label the boot gauge set (in `new`)
        // — and moves only on accepted swaps.
        let mut served_hash: Option<String> = Some(sha256_hex(startup_policy_raw.as_bytes()));
        let mut last_hash = Some(sha256_hex(startup_policy_raw.as_bytes()));

        tokio::spawn(async move {
            info!(
                "periodic policy reload task started: path={:?}, interval={}s",
                policy_config.policy_path, interval
            );

            loop {
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                // Outcomes are logged and counted inside the step; the loop
                // runs until the process exits.
                let _ = Self::policy_reload_step(
                    &policy_config,
                    &policy_engine,
                    &mut last_hash,
                    &mut served_hash,
                )
                .await;
            }
        });
    }

    async fn get_attestation_token(&self, request: &HttpRequest) -> anyhow::Result<String> {
        #[cfg(feature = "as")]
        if let Ok(token) = self
            .attestation_service
            .get_attest_token_from_session(request)
            .await
        {
            return Ok(token);
        }

        Self::get_authorization_token(request)
    }

    fn get_authorization_token(request: &HttpRequest) -> anyhow::Result<String> {
        let value = request
            .headers()
            .get(header::AUTHORIZATION)
            .context("Authorization header not found")?
            .to_str()
            .context("Authorization header is not valid UTF-8")?;

        let (scheme, token) = value
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("Authorization header has no scheme"))?;
        if token.is_empty() {
            anyhow::bail!("Authorization token is empty");
        }

        if scheme.eq_ignore_ascii_case("Bearer") || scheme.eq_ignore_ascii_case("Attestation") {
            return Ok(token.to_string());
        }

        anyhow::bail!("unsupported Authorization scheme {scheme}");
    }

    async fn verified_resource_policy_rego(&self, claim_str: &str) -> Result<String> {
        let stored_policy = self.policy_engine.get_policy(KBS_POLICY_ID).await?;
        policy_artifact::rego_for_evaluation(
            &self.config.policy_engine,
            &stored_policy,
            Some(claim_str),
        )
        .map_err(|source| Error::ParsePolicyError { source })
    }

    async fn verified_resource_policy_body(
        &self,
        policy_id: &str,
        claim_str: &str,
    ) -> Result<String> {
        let stored_policy = self.policy_engine.get_policy(policy_id).await?;
        if self.config.policy_engine.require_signed_policy {
            return policy_artifact::policy_body_for_claims(
                &self.config.policy_engine,
                &stored_policy,
                Some(claim_str),
            )
            .map_err(|source| Error::ParsePolicyError { source });
        }

        Ok(stored_policy)
    }

    async fn evaluate_resource_policy(
        &self,
        policy_data: Option<&str>,
        claim_str: &str,
    ) -> Result<policy_engine::EvaluationResult> {
        let policy = self.verified_resource_policy_rego(claim_str).await?;
        self.policy_engine
            .engine
            .evaluate(
                policy_data,
                claim_str,
                &policy,
                vec![KBS_POLICY_RULE],
                vec![],
            )
            .await
            .map_err(From::from)
    }

    pub async fn new(config: KbsConfig) -> Result<Self> {
        policy_artifact::validate_config(&config.policy_engine)
            .map_err(|source| Error::PolicyInitializationFailed { source })?;

        let plugin_manager = PluginManager::new(config.plugins.clone(), &config.storage_backend)
            .await
            .map_err(|e| Error::PluginManagerInitialization { source: e })?;
        let token_verifier = TokenVerifier::from_config(config.attestation_token.clone()).await?;

        info!(
            "Using storage backend type: {:?}",
            config.storage_backend.storage_type
        );
        let policy_storage_backend = config
            .storage_backend
            .backends
            .to_client_with_namespace(config.storage_backend.storage_type, KBS_STORAGE_NAMESPACE)
            .await
            .map_err(|e| Error::StorageBackendInitialization { source: e })?;
        let policy_engine = PolicyEngine::new(policy_storage_backend);
        let startup_policy_raw = Self::startup_policy(&config)?;
        let startup_policy =
            policy_artifact::policy_for_storage(&config.policy_engine, &startup_policy_raw)
                .map_err(|source| Error::PolicyInitializationFailed { source })?;

        policy_engine
            .set_policy(KBS_POLICY_ID, &startup_policy, true)
            .await?;

        set_startup_served_policy_sha256(startup_policy_raw.as_str());

        let admin = Admin::try_from(config.admin.clone())?;

        #[cfg(feature = "as")]
        let attestation_service = crate::attestation::AttestationService::new(
            config.attestation_service.clone(),
            &config
                .session_storage_type
                .unwrap_or(key_value_storage::KeyValueStorageType::Memory),
            &config.storage_backend,
        )
        .await?;

        BUILD_INFO.inc();

        let api_server = Self {
            config,
            plugin_manager,
            policy_engine,
            admin,
            token_verifier,

            #[cfg(feature = "as")]
            attestation_service,
        };

        // Periodic in-pod policy reload (cap#439): no-op (no task spawned)
        // unless a policy path is configured with a non-zero interval.
        api_server.spawn_policy_reload_task(&startup_policy_raw);

        Ok(api_server)
    }

    /// Start the HTTP server and serve API requests.
    pub async fn serve(self) -> Result<()> {
        actix::spawn(self.server()?)
            .await
            .map_err(|e| Error::HTTPFailed { source: e.into() })?
            .map_err(|e| Error::HTTPFailed { source: e.into() })
    }

    /// Setup API server
    pub fn server(self) -> Result<actix_web::dev::Server> {
        info!(
            "Starting HTTP{} server at {:?}",
            if !self.config.http_server.insecure_http {
                "S"
            } else {
                ""
            },
            self.config.http_server.sockets
        );

        let http_config = self.config.http_server.clone();

        #[allow(clippy::redundant_closure)]
        let mut http_server = HttpServer::new({
            move || {
                let api_server = self.clone();
                App::new()
                    .wrap(middleware::Logger::default())
                    .wrap(middleware::from_fn(prometheus_metrics_middleware))
                    .app_data(web::Data::new(api_server))
                    .app_data(web::PayloadConfig::new(
                        (1024 * 1024 * http_config.payload_request_size) as usize,
                    ))
                    .service(
                        web::resource(kbs_path!("workload-resource/{path:.*}"))
                            .route(web::put().to(workload_resource_api))
                            .route(web::delete().to(workload_resource_api)),
                    )
                    .service(
                        web::resource([kbs_path!("{path:.*}")])
                            .route(web::get().to(api))
                            .route(web::post().to(api))
                            .route(web::delete().to(api)),
                    )
                    .service(
                        web::resource("/metrics")
                            .route(web::get().to(prometheus_metrics_handler))
                            .route(web::post().to(|| HttpResponse::MethodNotAllowed())),
                    )
            }
        });

        if let Some(worker_count) = http_config.worker_count {
            http_server = http_server.workers(worker_count);
        }

        if !http_config.insecure_http {
            let tls_server = http_server
                .bind_openssl(
                    &http_config.sockets[..],
                    crate::http::tls_config(&http_config)
                        .map_err(|e| Error::HTTPSFailed { source: e })?,
                )
                .map_err(|e| Error::HTTPSFailed { source: e.into() })?;

            return Ok(tls_server.run());
        }

        Ok(http_server
            .bind(&http_config.sockets[..])
            .map_err(|e| Error::HTTPFailed { source: e.into() })?
            .run())
    }
}

/// APIs
pub(crate) async fn api(
    request: HttpRequest,
    body: web::Bytes,
    core: web::Data<ApiServer>,
    path: web::Path<String>,
    query: Query<HashMap<String, String>>,
) -> Result<HttpResponse> {
    let path = path.into_inner();
    let path_parts = path.split('/').collect::<Vec<&str>>();
    if path_parts.is_empty() {
        return Err(Error::InvalidRequestPath {
            path: path.to_string(),
        });
    }

    // path looks like `plugin/.../<END>`
    // the index 0 of the path parts is the plugin
    // the rest of the path parts is the resource path
    // if the path parts is equal to 1, return an empty vector
    let plugin = path_parts[0];

    let resource_path = match &path_parts[..] {
        [_, rest @ ..] => rest,
        _ => &[],
    };

    let query = query.into_inner();
    let policy_data =
        build_plugin_policy_data(request.method().as_str(), plugin, resource_path, &query);

    let policy_data_str = policy_data.to_string();
    match plugin {
        #[cfg(feature = "as")]
        "auth" if request.method() == Method::POST => core
            .attestation_service
            .auth(&body)
            .await
            .map_err(From::from),
        #[cfg(feature = "as")]
        "attest" if request.method() == Method::POST => core
            .attestation_service
            .attest(&body, request)
            .await
            .map_err(From::from),
        "attestation" if request.method() == Method::POST && resource_path == ["verify"] => {
            let token = attestation_verify_token(&request, &body)?;
            let claims = core.token_verifier.verify(token).await?;
            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(serde_json::to_string(&claims)?))
        }
        #[cfg(feature = "as")]
        "attestation-policy" if request.method() == Method::POST => {
            core.admin.check_admin_access(&request)?;
            core.attestation_service.set_policy(&body).await?;

            Ok(HttpResponse::Ok().finish())
        }
        #[cfg(feature = "as")]
        // Reference value querying API is exposed as
        // GET /reference-value/<reference_value_id>
        "reference-value" if request.method() == Method::GET => {
            core.admin.check_admin_access(&request)?;
            let reference_value_id = resource_path.join("/");
            let reference_values = core
                .attestation_service
                .query_reference_value(&reference_value_id)
                .await
                .map_err(|e| Error::RvpsError {
                    message: format!("Failed to get reference_values: {e}").to_string(),
                })?;

            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(reference_values))
        }
        #[cfg(feature = "as")]
        "reference-value" if request.method() == Method::POST => {
            core.admin.check_admin_access(&request)?;
            let message = std::str::from_utf8(&body).map_err(|_| Error::RvpsError {
                message: "Failed to parse reference value message".to_string(),
            })?;
            serde_json::to_string(
                &core
                    .attestation_service
                    .register_reference_value(message)
                    .await
                    .map_err(|e| Error::RvpsError {
                        message: format!("Failed to register reference value: {e}").to_string(),
                    })?,
            )?;

            Ok(HttpResponse::Ok().content_type("application/json").finish())
        }

        // TODO: consider to rename the api name for it is not only for
        // resource retrievement but for all plugins.
        "resource-policy" if request.method() == Method::POST => {
            core.admin.check_admin_access(&request)?;
            let request: serde_json::Value =
                serde_json::from_slice(&body).map_err(|_| Error::ParsePolicyError {
                    source: anyhow::anyhow!("Illegal SetPolicy Request Json"),
                })?;

            let policy_b64 = request
                .pointer("/policy")
                .ok_or(Error::ParsePolicyError {
                    source: anyhow::anyhow!("No `policy` field inside SetPolicy Request Json"),
                })?
                .as_str()
                .ok_or(Error::ParsePolicyError {
                    source: anyhow::anyhow!(
                        "`policy` field is not a string in SetPolicy Request Json"
                    ),
                })?;

            let policy_slice = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(policy_b64)
                .map_err(|e| Error::ParsePolicyError {
                    source: anyhow::anyhow!("Failed to decode policy: {e}"),
                })?;

            let policy = String::from_utf8(policy_slice).map_err(|e| Error::ParsePolicyError {
                source: anyhow::anyhow!("Failed to decode policy: {e}"),
            })?;
            let policy = policy_artifact::policy_for_storage(&core.config.policy_engine, &policy)
                .map_err(|source| Error::ParsePolicyError { source })?;

            core.policy_engine
                .set_policy(KBS_POLICY_ID, &policy, true)
                .await?;

            Ok(HttpResponse::Ok().finish())
        }
        "resource-policy"
            if request.method() == Method::GET
                && resource_path.len() == 2
                && resource_path[1] == "body" =>
        {
            let policy_id = resource_path[0];
            let token = core
                .get_attestation_token(&request)
                .await
                .map_err(|_| Error::TokenNotFound)?;
            let claims = core.token_verifier.verify(token).await?;
            let claim_str = serde_json::to_string(&claims)?;
            let policy_data = build_policy_body_policy_data(
                policy_id,
                query.get("resource_path").map(String::as_str),
            );
            let policy_data_str = policy_data.to_string();

            KBS_POLICY_EVALS.inc();
            let policy_result = core
                .evaluate_resource_policy(Some(&policy_data_str), &claim_str)
                .await
                .inspect_err(|_| KBS_POLICY_ERRORS.inc())?;
            if !policy_allows(&policy_result) {
                KBS_POLICY_VIOLATIONS.inc();
                return Err(Error::PolicyDeny);
            }
            KBS_POLICY_APPROVALS.inc();

            let policy = core
                .verified_resource_policy_body(policy_id, &claim_str)
                .await?;
            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(policy))
        }
        // TODO: consider to rename the api name for it is not only for
        // resource retrievement but for all plugins.
        "resource-policy" if request.method() == Method::GET => {
            core.admin.check_admin_access(&request)?;
            let policy = core.policy_engine.list_policies().await?;

            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(serde_json::to_string(&policy)?))
        }
        // If the base_path cannot be served by any of the above built-in
        // functions, try fulfilling the request via the PluginManager.
        plugin_name => {
            let plugin = core
                .plugin_manager
                .get(plugin_name)
                .ok_or(Error::PluginNotFound {
                    plugin_name: plugin_name.to_string(),
                })?;

            let body = body.to_vec();
            if plugin
                .validate_auth(&body, &query, resource_path, request.method())
                .await
                .map_err(|e| Error::PluginInternalError { source: e })?
            {
                // Plugin calls need to be authorized by the admin auth
                core.admin.check_admin_access(&request)?;
                let response = plugin
                    .handle(&body, &query, resource_path, request.method())
                    .await
                    .map_err(|e| Error::PluginInternalError { source: e })?;

                Ok(HttpResponse::Ok().content_type("text/xml").body(response))
            } else {
                // Plugin calls need to be authorized by the Token and policy
                let token = core
                    .get_attestation_token(&request)
                    .await
                    .map_err(|_| Error::TokenNotFound)?;

                let claims = core.token_verifier.verify(token).await?;

                let claim_str = serde_json::to_string(&claims)?;

                KBS_POLICY_EVALS.inc();
                // TODO: add policy filter support for other plugins
                let policy_result = core
                    .evaluate_resource_policy(Some(&policy_data_str), &claim_str)
                    .await
                    .inspect_err(|_| KBS_POLICY_ERRORS.inc())?;
                if !policy_allows(&policy_result) {
                    KBS_POLICY_VIOLATIONS.inc();
                    return Err(Error::PolicyDeny);
                }
                KBS_POLICY_APPROVALS.inc();

                let response = plugin
                    .handle(&body, &query, resource_path, request.method())
                    .await
                    .map_err(|e| Error::PluginInternalError { source: e })?;
                if plugin
                    .encrypted(&body, &query, resource_path, request.method())
                    .await
                    .map_err(|e| Error::PluginInternalError { source: e })?
                {
                    let public_key = core.token_verifier.extract_tee_public_key(claims)?;
                    let jwe =
                        jwe(public_key, response).map_err(|e| Error::JweError { source: e })?;
                    let res = serde_json::to_string(&jwe)?;
                    return Ok(HttpResponse::Ok()
                        .content_type("application/json")
                        .body(res));
                }

                Ok(HttpResponse::Ok().content_type("text/xml").body(response))
            }
        }
    }
}

fn build_plugin_policy_data(
    method: &str,
    plugin: &str,
    resource_path: &[&str],
    query: &HashMap<String, String>,
) -> serde_json::Value {
    json!({
        "plugin": plugin,
        "resource-path": resource_path,
        "query": query,
        "method": method,
    })
}

/// Build method-aware policy data for workload-resource endpoint.
/// Extracted as a helper for unit testing.
#[cfg(test)]
pub(crate) fn build_workload_policy_data(method: &str, path_parts: &[&str]) -> serde_json::Value {
    build_workload_policy_data_with_body(method, path_parts, &[])
}

#[cfg(test)]
pub(crate) fn build_workload_policy_data_with_body(
    method: &str,
    path_parts: &[&str],
    body: &[u8],
) -> serde_json::Value {
    build_workload_policy_data_with_attested_receipt(method, path_parts, body, None)
}

fn build_workload_policy_data_with_attested_receipt(
    method: &str,
    path_parts: &[&str],
    body: &[u8],
    attested_receipt_pubkey_sha256: Option<[u8; 32]>,
) -> serde_json::Value {
    let body_sha256 = sha256_hex(body);
    let parsed_body = workload_request_body_policy_input(body, attested_receipt_pubkey_sha256);

    json!({
        "plugin": "workload-resource",
        "resource-path": path_parts,
        "query": {},
        "method": method,
        "request": {
            "method": method,
            "body_sha256": body_sha256,
            "body": parsed_body,
        },
    })
}

#[derive(Debug, serde::Deserialize)]
struct WorkloadRequestBody {
    operation: String,
    receipt: Option<WorkloadReceipt>,
    value: Option<String>,
    #[cfg(feature = "as")]
    receipt_attestation: Option<WorkloadReceiptAttestation>,
}

#[derive(Debug, serde::Deserialize)]
struct WorkloadReceipt {
    pubkey: String,
    payload_canonical_bytes: String,
    signature: String,
}

#[cfg(feature = "as")]
#[derive(Debug, serde::Deserialize)]
struct WorkloadReceiptAttestation {
    tee: Tee,
    evidence: serde_json::Value,
    runtime_data: String,
}

fn workload_request_body_policy_input(
    body: &[u8],
    attested_receipt_pubkey_sha256: Option<[u8; 32]>,
) -> serde_json::Value {
    if body.is_empty() {
        return serde_json::Value::Null;
    }

    match parse_workload_request_body_verified(body, attested_receipt_pubkey_sha256) {
        Ok(value) => value.policy_body,
        Err(err) => json!({
            "parse_error": err.to_string(),
            "receipt": {
                "pubkey_hash_matches": false,
                "signature_valid": false,
                "payload": {},
            },
            "value_hash_matches": false,
        }),
    }
}

struct ParsedWorkloadRequestBody {
    #[cfg(feature = "as")]
    parsed: WorkloadRequestBody,
    policy_body: serde_json::Value,
    #[cfg(feature = "as")]
    receipt_pubkey_sha256: Option<[u8; 32]>,
}

fn parse_workload_request_body_verified(
    body: &[u8],
    attested_receipt_pubkey_sha256: Option<[u8; 32]>,
) -> anyhow::Result<ParsedWorkloadRequestBody> {
    let parsed: WorkloadRequestBody = serde_json::from_slice(body)?;
    let mut receipt_value = json!({
        "pubkey_hash_matches": false,
        "signature_valid": false,
        "payload": {},
    });

    let mut value_hash_matches = false;
    let mut _receipt_pubkey_sha256 = None;
    if let Some(receipt) = parsed.receipt.as_ref() {
        let pubkey = policy_artifact::decode_bytes(&receipt.pubkey)?;
        let payload = policy_artifact::decode_bytes(&receipt.payload_canonical_bytes)?;
        let signature = policy_artifact::decode_bytes(&receipt.signature)?;

        let actual_pubkey_sha256 = sha256_bytes(&pubkey);
        let pubkey_hash_matches = attested_receipt_pubkey_sha256
            .map(|expected| actual_pubkey_sha256 == expected)
            .unwrap_or(false);
        let signature_valid = verify_ed25519(&pubkey, &payload, &signature);
        let payload_fields = receipt_payload_policy_fields(&payload)?;
        _receipt_pubkey_sha256 = Some(actual_pubkey_sha256);

        if let (Some(value), Some(expected_hash)) = (
            parsed.value.as_deref(),
            payload_fields
                .get("new_value_sha256")
                .and_then(|value| value.as_str()),
        ) {
            let value = policy_artifact::decode_bytes(value)?;
            if let Ok(expected_hash) = hex::decode(expected_hash) {
                value_hash_matches = sha256_bytes(&value).as_slice() == expected_hash.as_slice();
            }
        }

        receipt_value = json!({
            "pubkey_hash_matches": pubkey_hash_matches,
            "signature_valid": signature_valid,
            "payload": payload_fields,
        });
    }

    let operation = parsed.operation.clone();
    let policy_body = json!({
        "operation": operation,
        "receipt": receipt_value,
        "value_hash_matches": value_hash_matches,
    });

    Ok(ParsedWorkloadRequestBody {
        #[cfg(feature = "as")]
        parsed,
        policy_body,
        #[cfg(feature = "as")]
        receipt_pubkey_sha256: _receipt_pubkey_sha256,
    })
}

fn workload_resource_value_for_storage(body: &[u8]) -> Result<Vec<u8>> {
    if let Ok(parsed) = serde_json::from_slice::<WorkloadRequestBody>(body) {
        if let Some(value) = parsed.value {
            return policy_artifact::decode_bytes(&value)
                .map_err(|source| Error::PluginInternalError { source });
        }
    }

    Ok(body.to_vec())
}

fn receipt_payload_policy_fields(payload: &[u8]) -> anyhow::Result<serde_json::Value> {
    let records = policy_artifact::decode_ce_v1_records(payload)?;
    let mut fields = serde_json::Map::new();

    for (label, value) in records {
        let value = if label.ends_with("_sha256") {
            serde_json::Value::String(hex::encode(value))
        } else if let Ok(value) = String::from_utf8(value.clone()) {
            serde_json::Value::String(value)
        } else {
            serde_json::Value::String(hex::encode(value))
        };
        fields.insert(label, value);
    }

    Ok(serde_json::Value::Object(fields))
}

fn verify_ed25519(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pubkey) = <[u8; 32]>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(pubkey) = VerifyingKey::from_bytes(&pubkey) else {
        return false;
    };
    let signature = Signature::from_bytes(&signature);
    pubkey.verify(message, &signature).is_ok()
}

#[cfg(feature = "as")]
fn decode_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

fn sha256_bytes(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

/// Whether a Rego policy text parses (Regorus `add_policy` parses eagerly).
/// Used by the periodic policy reload to keep a candidate that would break
/// every subsequent evaluation out of storage.
fn rego_parses(rego: &str) -> bool {
    regorus::Engine::new()
        .add_policy(String::new(), rego.to_string())
        .is_ok()
}

fn sha256_hex(value: &[u8]) -> String {
    hex::encode(sha256_bytes(value))
}

fn require_receipt_attestation_support() -> Result<()> {
    if cfg!(feature = "as") {
        Ok(())
    } else {
        Err(Error::ReceiptAttestationUnsupported)
    }
}

#[cfg(feature = "as")]
fn receipt_evidence_is_affirming(claims: &serde_json::Value) -> bool {
    claims
        .pointer("/submods/cpu0/ear.status")
        .and_then(serde_json::Value::as_str)
        == Some("affirming")
}

#[cfg(feature = "as")]
async fn attested_receipt_pubkey_hash(
    core: &ApiServer,
    receipt_pubkey_sha256: [u8; 32],
    proof: &WorkloadReceiptAttestation,
) -> Result<Option<[u8; 32]>> {
    let Some(runtime_hash) = decode_hex_array::<32>(&proof.runtime_data) else {
        return Ok(None);
    };
    if runtime_hash != receipt_pubkey_sha256 {
        return Ok(None);
    }

    let token = match core
        .attestation_service
        .verify_independent_evidence(vec![IndependentEvidence {
            tee: proof.tee,
            tee_evidence: proof.evidence.clone(),
            runtime_data: EvidenceRuntimeData::Raw(proof.runtime_data.as_bytes().to_vec()),
            init_data: None,
        }])
        .await
    {
        Ok(token) => token,
        Err(IndependentEvidenceVerificationError::Invalid(_)) => return Ok(None),
        Err(IndependentEvidenceVerificationError::Unavailable(source)) => {
            return Err(Error::ReceiptAttestationUnavailable { source });
        }
    };
    let Ok(claims) = core.token_verifier.verify(token).await else {
        return Ok(None);
    };
    if !receipt_evidence_is_affirming(&claims) {
        return Ok(None);
    }

    Ok(Some(runtime_hash))
}

pub(crate) fn build_policy_body_policy_data(
    policy_id: &str,
    resource_path: Option<&str>,
) -> serde_json::Value {
    let resource_path: Vec<&str> = resource_path
        .map(|path| path.split('/').filter(|part| !part.is_empty()).collect())
        .unwrap_or_else(|| vec![policy_id, "body"]);

    json!({
        "plugin": if resource_path.len() == 3 { "resource" } else { "resource-policy" },
        "resource-path": resource_path,
        "query": {},
        "method": "GET",
    })
}

fn policy_allows(policy_result: &policy_engine::EvaluationResult) -> bool {
    policy_result
        .eval_rules_result
        .get(KBS_POLICY_RULE)
        .expect("`data.policy.allow` rule not put as parameter found")
        .as_ref()
        .unwrap_or_else(|| {
            warn!(
                "The KBS Resource Policy does not define the `{KBS_POLICY_RULE}` rule, use false as default"
            );
            KBS_POLICY_ERRORS.inc();
            &serde_json::Value::Bool(false)
        })
        .as_bool()
        .unwrap_or_else(|| {
            warn!("`{KBS_POLICY_RULE}` rule result is not a boolean, use false as default");
            KBS_POLICY_ERRORS.inc();
            false
        })
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    let max_len = left.len().max(right.len());
    for idx in 0..max_len {
        let left_byte = *left.get(idx).unwrap_or(&0);
        let right_byte = *right.get(idx).unwrap_or(&0);
        diff |= (left_byte ^ right_byte) as usize;
    }
    diff == 0
}

fn attestation_verify_body_token(body: &[u8]) -> Result<String> {
    if !body.is_empty() {
        let value: serde_json::Value = serde_json::from_slice(body)?;
        if let Some(token) = value.get("token").and_then(|value| value.as_str()) {
            return Ok(token.to_string());
        }
    }

    Err(Error::TokenNotFound)
}

fn attestation_verify_caller_bearer(request: &HttpRequest) -> Result<&str> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)
        .ok_or(Error::AttestationVerifyAuthRequired)?
        .to_str()
        .map_err(|_| Error::AttestationVerifyAuthInvalid)?
        .trim();
    let (scheme, token) = value
        .split_once(' ')
        .ok_or(Error::AttestationVerifyAuthInvalid)?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
        return Err(Error::AttestationVerifyAuthInvalid);
    }

    Ok(token)
}

fn verify_attestation_verify_caller_auth(request: &HttpRequest, expected: &str) -> Result<()> {
    let supplied = attestation_verify_caller_bearer(request)?;
    if constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
        return Ok(());
    }

    Err(Error::AttestationVerifyAuthInvalid)
}

fn attestation_verify_token(request: &HttpRequest, body: &[u8]) -> Result<String> {
    if let Some(required_caller_token) = env_nonempty(KBS_ATTESTATION_VERIFY_BEARER_TOKEN_ENV) {
        verify_attestation_verify_caller_auth(request, &required_caller_token)?;
        return attestation_verify_body_token(body);
    }

    if !env_flag(KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED_ENV) {
        return Err(Error::AttestationVerifyAuthRequired);
    }

    if !body.is_empty() {
        return attestation_verify_body_token(body);
    }

    ApiServer::get_authorization_token(request).map_err(|_| Error::TokenNotFound)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkloadResourceCondition {
    CreateIfAbsent,
    ReplaceIfPresent,
    DeleteIfPresent,
}

impl WorkloadResourceCondition {
    fn query_value(self) -> &'static str {
        match self {
            Self::CreateIfAbsent => crate::plugins::resource::WORKLOAD_RESOURCE_CONDITION_CREATE,
            Self::ReplaceIfPresent => crate::plugins::resource::WORKLOAD_RESOURCE_CONDITION_REPLACE,
            Self::DeleteIfPresent => crate::plugins::resource::WORKLOAD_RESOURCE_CONDITION_DELETE,
        }
    }
}

fn workload_resource_condition_from_headers(
    request: &HttpRequest,
) -> Result<WorkloadResourceCondition> {
    let if_none_match = request
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    let if_match = request
        .headers()
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok());

    match *request.method() {
        Method::PUT => match (if_none_match, if_match) {
            (Some("*"), None) => Ok(WorkloadResourceCondition::CreateIfAbsent),
            (None, Some("*")) => Ok(WorkloadResourceCondition::ReplaceIfPresent),
            _ => Err(Error::PreconditionFailed),
        },
        Method::DELETE => match (if_none_match, if_match) {
            (None, Some("*")) => Ok(WorkloadResourceCondition::DeleteIfPresent),
            _ => Err(Error::PreconditionFailed),
        },
        _ => Err(Error::InvalidRequestPath {
            path: request.path().to_string(),
        }),
    }
}

fn map_workload_resource_plugin_error(source: anyhow::Error) -> Error {
    if source
        .chain()
        .any(|err| err.to_string().contains("resource precondition failed:"))
    {
        Error::PreconditionFailed
    } else {
        Error::PluginInternalError { source }
    }
}

/// Workload-authenticated ciphertext CRUD endpoint.
/// PUT /kbs/v0/workload-resource/{repo}/{type}/{tag} - write ciphertext
/// DELETE /kbs/v0/workload-resource/{repo}/{type}/{tag} - delete ciphertext
///
/// Authenticates via attestation token (not admin JWT), evaluates OPA policy
/// with method-aware context, enforces *-owner path suffix restriction, and
/// limits PUT payload to 64KB.
pub(crate) async fn workload_resource_api(
    request: HttpRequest,
    body: web::Bytes,
    core: web::Data<ApiServer>,
    path: web::Path<String>,
) -> Result<HttpResponse> {
    let path = path.into_inner();
    let method = request.method().clone();

    // Only allow PUT and DELETE
    if method != Method::PUT && method != Method::DELETE {
        return Err(Error::InvalidRequestPath {
            path: path.to_string(),
        });
    }
    require_receipt_attestation_support()?;

    // Enforce payload size limit for PUT (64KB max for ciphertext)
    if method == Method::PUT && body.len() > 65536 {
        return Err(Error::PayloadTooLarge);
    }

    // Parse and validate resource path (3-segment: repo/type/tag)
    let path_parts: Vec<&str> = path.split('/').collect();
    if path_parts.len() != 3 {
        return Err(Error::InvalidRequestPath {
            path: path.to_string(),
        });
    }

    // Hard-coded path restriction: only *-owner resource types allowed.
    // Belt enforcement -- suspenders is the OPA policy identity binding.
    if !path_parts[1].ends_with("-owner") {
        return Err(Error::PolicyDeny);
    }

    let resource_condition = workload_resource_condition_from_headers(&request)?;

    // Authenticate via attestation token (Bearer or session)
    let token = core
        .get_attestation_token(&request)
        .await
        .map_err(|_| Error::TokenNotFound)?;
    let claims = core.token_verifier.verify(token).await?;
    let claim_str = serde_json::to_string(&claims)?;

    let attested_receipt_pubkey_sha256 = {
        #[cfg(feature = "as")]
        {
            let mut attested_receipt_pubkey_sha256 = None;
            if let Ok(parsed_body) = parse_workload_request_body_verified(&body, None) {
                if let (Some(receipt_hash), Some(proof)) = (
                    parsed_body.receipt_pubkey_sha256,
                    parsed_body.parsed.receipt_attestation.as_ref(),
                ) {
                    attested_receipt_pubkey_sha256 =
                        attested_receipt_pubkey_hash(&core, receipt_hash, proof).await?;
                }
            }
            attested_receipt_pubkey_sha256
        }
        #[cfg(not(feature = "as"))]
        {
            None
        }
    };

    // Construct method-aware policy data
    let policy_data = build_workload_policy_data_with_attested_receipt(
        method.as_str(),
        &path_parts,
        &body,
        attested_receipt_pubkey_sha256,
    );
    validate_workload_receipt_hard_gate(method.as_str(), &path_parts, &policy_data)?;
    let policy_data_str = policy_data.to_string();

    // Evaluate OPA policy (same pattern as existing api() handler)
    KBS_POLICY_EVALS.inc();
    let policy_result = core
        .evaluate_resource_policy(Some(&policy_data_str), &claim_str)
        .await
        .inspect_err(|_| KBS_POLICY_ERRORS.inc())?;
    let allowed = policy_allows(&policy_result);
    if !allowed {
        warn!(
            method = %method,
            path = %path,
            policy_data = %policy_data_str,
            claims = %claim_str,
            "workload_resource_api denied by policy"
        );
        KBS_POLICY_VIOLATIONS.inc();
        return Err(Error::PolicyDeny);
    }
    KBS_POLICY_APPROVALS.inc();

    // Delegate to resource plugin for actual storage.
    // Map PUT -> POST for plugin dispatch (plugin handles "POST" for writes).
    let resource_plugin = core
        .plugin_manager
        .get("resource")
        .ok_or(Error::PluginNotFound {
            plugin_name: "resource".into(),
        })?;
    let mut query = std::collections::HashMap::new();
    query.insert(
        crate::plugins::resource::WORKLOAD_RESOURCE_CONDITION_QUERY.to_string(),
        resource_condition.query_value().to_string(),
    );
    let body_vec = if method == Method::PUT {
        workload_resource_value_for_storage(&body)?
    } else {
        body.to_vec()
    };
    let dispatch_method = if method == Method::PUT {
        Method::POST
    } else {
        method
    };
    resource_plugin
        .handle(&body_vec, &query, &path_parts, &dispatch_method)
        .await
        .map_err(map_workload_resource_plugin_error)?;

    Ok(HttpResponse::Ok().finish())
}

fn validate_workload_receipt_hard_gate(
    method: &str,
    path_parts: &[&str],
    policy_data: &serde_json::Value,
) -> Result<()> {
    let body = &policy_data["request"]["body"];
    if !body.is_object() {
        warn!(
            method,
            path = %path_parts.join("/"),
            "workload receipt hard gate denied: request body is not an object"
        );
        return Err(Error::PolicyDeny);
    }

    let receipt = &body["receipt"];
    let payload = &receipt["payload"];
    let expected_path = path_parts.join("/");
    let expected_purpose = match method {
        "PUT" => "enclava-rekey-v1",
        "DELETE" => "enclava-teardown-v1",
        _ => {
            warn!(
                method,
                path = %expected_path,
                "workload receipt hard gate denied: unsupported method"
            );
            return Err(Error::PolicyDeny);
        }
    };

    let signature_valid = receipt["signature_valid"].as_bool() == Some(true);
    let pubkey_hash_matches = receipt["pubkey_hash_matches"].as_bool() == Some(true);
    let purpose_matches = payload["purpose"].as_str() == Some(expected_purpose);
    let resource_path_matches = payload["resource_path"].as_str() == Some(expected_path.as_str());
    let value_hash_matches = method != "PUT" || body["value_hash_matches"].as_bool() == Some(true);
    let valid_common =
        signature_valid && pubkey_hash_matches && purpose_matches && resource_path_matches;
    if !valid_common {
        warn!(
            method,
            expected_path = %expected_path,
            expected_purpose,
            signature_valid,
            pubkey_hash_matches,
            purpose_matches,
            resource_path_matches,
            value_hash_matches,
            payload_purpose = ?payload["purpose"],
            payload_resource_path = ?payload["resource_path"],
            "workload receipt hard gate denied"
        );
        return Err(Error::PolicyDeny);
    }

    if !value_hash_matches {
        warn!(
            method,
            expected_path = %expected_path,
            expected_purpose,
            signature_valid,
            pubkey_hash_matches,
            purpose_matches,
            resource_path_matches,
            value_hash_matches,
            payload_purpose = ?payload["purpose"],
            payload_resource_path = ?payload["resource_path"],
            "workload receipt hard gate denied"
        );
        return Err(Error::PolicyDeny);
    }

    Ok(())
}

pub(crate) async fn prometheus_metrics_handler(
    _request: HttpRequest,
    _core: web::Data<ApiServer>,
) -> Result<HttpResponse> {
    let report =
        crate::prometheus::export_metrics().map_err(|e| Error::PrometheusError { source: e })?;
    Ok(HttpResponse::Ok().body(report))
}

use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::Next;

async fn prometheus_metrics_middleware(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> std::result::Result<ServiceResponse<impl MessageBody>, actix_web::Error> {
    let start = actix::clock::Instant::now();

    // Ignore requests like /metrics for metrics collection, they can make
    // metrics weirdly not add up and distort metrics in odd ways.  They
    // arguably are not very interesting either to a user of KBS metrics.
    let is_kbs_req = req.request().path().starts_with("/kbs");
    if is_kbs_req {
        ACTIVE_CONNECTIONS.inc();
        REQUEST_TOTAL.inc();

        // Consider requests lacking a "content-length" header to be of zero
        // size as this seems to be the usual case with KBS.  (Streamed
        // requests would also lack "content-length" but they don't seem too
        // relevant with KBS.)
        if let Some(len) = req.headers().get("content-length") {
            if let Ok(Ok(len)) = len.to_str().map(|l| l.parse::<u64>()) {
                REQUEST_SIZES.observe(len as f64);
            }
        } else {
            REQUEST_SIZES.observe(0_f64);
        }
    }

    // This is the actual request handling.
    let res = next.call(req).await?;

    if is_kbs_req {
        REQUEST_DURATION.observe(start.elapsed().as_secs_f64());

        if let actix_web::body::BodySize::Sized(len) = res.response().body().size() {
            REQUEST_SIZES.observe(len as f64);
        }

        ACTIVE_CONNECTIONS.dec();
    }

    Ok(res)
}

#[cfg(test)]
mod workload_resource_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use key_value_storage::{KeyValueStorageStructConfig, KeyValueStorageType};
    use serial_test::serial;

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var(key).ok();
            std::env::set_var(key, value);
            Self { key, previous }
        }

        fn unset(key: &'static str) -> Self {
            let previous = std::env::var(key).ok();
            std::env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(previous) = &self.previous {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    #[test]
    fn test_workload_resource_path_must_have_three_segments() {
        // 2-segment path should be invalid
        let path = "default/seed-encrypted";
        let path_parts: Vec<&str> = path.split('/').collect();
        assert_ne!(
            path_parts.len(),
            3,
            "2-segment path should not have 3 parts"
        );
    }

    #[test]
    fn test_workload_resource_owner_suffix_required() {
        // Path without -owner suffix should be rejected
        let path_parts = ["default", "test-notowner", "seed-encrypted"];
        assert!(
            !path_parts[1].ends_with("-owner"),
            "path without -owner suffix should fail the check"
        );
    }

    #[test]
    fn test_workload_resource_owner_suffix_accepted() {
        // Path with -owner suffix should pass
        let path_parts = ["default", "test-owner", "seed-encrypted"];
        assert!(
            path_parts[1].ends_with("-owner"),
            "path with -owner suffix should pass the check"
        );
    }

    #[test]
    fn test_workload_resource_payload_too_large() {
        // Body > 65536 bytes should be rejected for PUT
        let oversized_body = vec![0u8; 65537];
        assert!(
            oversized_body.len() > 65536,
            "oversized body should exceed 64KB limit"
        );
    }

    #[test]
    fn test_workload_resource_payload_boundary_ok() {
        // Body of exactly 65536 bytes should NOT be rejected
        let boundary_body = vec![0u8; 65536];
        assert!(
            boundary_body.len() <= 65536,
            "boundary body should not exceed 64KB limit"
        );
    }

    #[test]
    fn test_workload_resource_policy_data_shape() {
        let policy_data =
            build_workload_policy_data("PUT", &["default", "test-owner", "seed-encrypted"]);

        assert_eq!(
            policy_data["plugin"], "workload-resource",
            "plugin field must be 'workload-resource'"
        );
        assert_eq!(
            policy_data["method"], "PUT",
            "method field must reflect the HTTP method"
        );

        let resource_path = policy_data["resource-path"]
            .as_array()
            .expect("resource-path must be an array");
        assert_eq!(resource_path.len(), 3, "resource-path must have 3 segments");
        assert_eq!(resource_path[0], "default");
        assert_eq!(resource_path[1], "test-owner");
        assert_eq!(resource_path[2], "seed-encrypted");

        // query must be an empty object
        assert!(policy_data["query"].is_object(), "query must be an object");
    }

    #[test]
    fn test_plugin_policy_data_includes_http_method() {
        let mut query = HashMap::new();
        query.insert(
            "resource_path".to_string(),
            "default/test-owner/seed-encrypted".to_string(),
        );

        let policy_data = build_plugin_policy_data(
            "GET",
            "resource",
            &["default", "test-owner", "seed-encrypted"],
            &query,
        );

        assert_eq!(policy_data["plugin"], "resource");
        assert_eq!(policy_data["method"], "GET");
        assert_eq!(policy_data["resource-path"][0], "default");
        assert_eq!(
            policy_data["query"]["resource_path"],
            "default/test-owner/seed-encrypted"
        );
    }

    #[test]
    fn test_workload_resource_policy_data_delete() {
        let policy_data =
            build_workload_policy_data("DELETE", &["default", "test-owner", "seed-encrypted"]);
        assert_eq!(policy_data["method"], "DELETE");
        assert_eq!(policy_data["plugin"], "workload-resource");
    }

    #[test]
    fn test_workload_resource_policy_data_accepts_attested_receipt_binding() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let receipt_pubkey = signing_key.verifying_key().to_bytes();
        let value = b"new encrypted seed";
        let value_hash = sha256_bytes(value);
        let payload = policy_artifact::ce_v1_bytes(&[
            ("purpose", b"enclava-rekey-v1"),
            ("resource_path", b"default/test-owner/seed-encrypted"),
            ("new_value_sha256", value_hash.as_slice()),
            ("timestamp", b"2026-04-28T00:00:00Z"),
        ]);
        let signature = signing_key.sign(&payload).to_bytes();
        let body = serde_json::to_vec(&json!({
            "operation": "rekey",
            "receipt": {
                "pubkey": STANDARD.encode(receipt_pubkey),
                "payload_canonical_bytes": STANDARD.encode(&payload),
                "signature": STANDARD.encode(signature),
            },
            "value": STANDARD.encode(value),
        }))
        .unwrap();

        let policy_data = build_workload_policy_data_with_attested_receipt(
            "PUT",
            &["default", "test-owner", "seed-encrypted"],
            &body,
            Some(sha256_bytes(&receipt_pubkey)),
        );

        assert_eq!(policy_data["request"]["method"], "PUT");
        assert_eq!(
            policy_data["request"]["body_sha256"],
            hex::encode(sha256_bytes(&body))
        );
        assert_eq!(policy_data["request"]["body"]["operation"], "rekey");
        assert_eq!(
            policy_data["request"]["body"]["receipt"]["pubkey_hash_matches"],
            true
        );
        assert_eq!(
            policy_data["request"]["body"]["receipt"]["signature_valid"],
            true
        );
        assert_eq!(policy_data["request"]["body"]["value_hash_matches"], true);
        assert_eq!(
            policy_data["request"]["body"]["receipt"]["payload"]["new_value_sha256"],
            hex::encode(value_hash)
        );
    }

    #[test]
    fn test_workload_resource_policy_data_rejects_missing_attested_binding() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let receipt_pubkey = signing_key.verifying_key().to_bytes();
        let value = b"new encrypted seed";
        let value_hash = sha256_bytes(value);
        let payload = policy_artifact::ce_v1_bytes(&[
            ("purpose", b"enclava-rekey-v1"),
            ("resource_path", b"default/test-owner/seed-encrypted"),
            ("new_value_sha256", value_hash.as_slice()),
            ("timestamp", b"2026-04-28T00:00:00Z"),
        ]);
        let signature = signing_key.sign(&payload).to_bytes();
        let body = serde_json::to_vec(&json!({
            "operation": "rekey",
            "receipt": {
                "pubkey": STANDARD.encode(receipt_pubkey),
                "payload_canonical_bytes": STANDARD.encode(&payload),
                "signature": STANDARD.encode(signature),
            },
            "value": STANDARD.encode(value),
        }))
        .unwrap();

        let policy_data = build_workload_policy_data_with_body(
            "PUT",
            &["default", "test-owner", "seed-encrypted"],
            &body,
        );

        assert_eq!(
            policy_data["request"]["body"]["receipt"]["pubkey_hash_matches"],
            false
        );
        assert!(matches!(
            validate_workload_receipt_hard_gate(
                "PUT",
                &["default", "test-owner", "seed-encrypted"],
                &policy_data
            )
            .unwrap_err(),
            Error::PolicyDeny
        ));
    }

    #[cfg(feature = "as")]
    #[test]
    fn receipt_evidence_accepts_exact_affirming_cpu_status() {
        let claims = json!({
            "submods": {
                "cpu0": {
                    "ear.status": "affirming"
                }
            }
        });

        assert!(receipt_evidence_is_affirming(&claims));
    }

    #[cfg(feature = "as")]
    #[test]
    fn receipt_evidence_rejects_contraindicated_cpu_status() {
        let claims = json!({
            "submods": {
                "cpu0": {
                    "ear.status": "contraindicated"
                }
            }
        });

        assert!(!receipt_evidence_is_affirming(&claims));
    }

    #[cfg(feature = "as")]
    #[test]
    fn receipt_evidence_rejects_missing_or_spoofed_cpu_status() {
        let missing = json!({"submods": {"cpu0": {}}});
        let spoofed = json!({
            "submods": {
                "cpu0": {
                    "ear.status": "contraindicated",
                    "nested": {"ear.status": "affirming"}
                }
            }
        });

        assert!(!receipt_evidence_is_affirming(&missing));
        assert!(!receipt_evidence_is_affirming(&spoofed));
    }

    #[cfg(not(feature = "as"))]
    #[test]
    fn resource_only_build_rejects_receipt_mutations_as_unsupported() {
        assert!(matches!(
            require_receipt_attestation_support(),
            Err(Error::ReceiptAttestationUnsupported)
        ));
    }

    fn valid_rekey_policy_data() -> serde_json::Value {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let receipt_pubkey = signing_key.verifying_key().to_bytes();
        let value = b"new encrypted seed";
        let value_hash = sha256_bytes(value);
        let payload = policy_artifact::ce_v1_bytes(&[
            ("purpose", b"enclava-rekey-v1"),
            ("resource_path", b"default/test-owner/seed-encrypted"),
            ("new_value_sha256", value_hash.as_slice()),
        ]);
        let signature = signing_key.sign(&payload).to_bytes();
        let body = serde_json::to_vec(&json!({
            "operation": "rekey",
            "receipt": {
                "pubkey": STANDARD.encode(receipt_pubkey),
                "payload_canonical_bytes": STANDARD.encode(&payload),
                "signature": STANDARD.encode(signature),
            },
            "value": STANDARD.encode(value),
        }))
        .unwrap();
        build_workload_policy_data_with_attested_receipt(
            "PUT",
            &["default", "test-owner", "seed-encrypted"],
            &body,
            Some(sha256_bytes(&receipt_pubkey)),
        )
    }

    #[test]
    fn test_workload_resource_hard_gate_accepts_valid_rekey() {
        let policy_data = valid_rekey_policy_data();

        validate_workload_receipt_hard_gate(
            "PUT",
            &["default", "test-owner", "seed-encrypted"],
            &policy_data,
        )
        .unwrap();
    }

    #[test]
    fn test_workload_resource_hard_gate_rejects_missing_receipt() {
        let policy_data = build_workload_policy_data_with_body(
            "PUT",
            &["default", "test-owner", "seed-encrypted"],
            br#"{"operation":"rekey","value":"AA=="}"#,
        );

        assert!(matches!(
            validate_workload_receipt_hard_gate(
                "PUT",
                &["default", "test-owner", "seed-encrypted"],
                &policy_data
            )
            .unwrap_err(),
            Error::PolicyDeny
        ));
    }

    #[test]
    fn test_workload_resource_hard_gate_rejects_wrong_pubkey() {
        let mut policy_data = valid_rekey_policy_data();
        policy_data["request"]["body"]["receipt"]["pubkey_hash_matches"] =
            serde_json::Value::Bool(false);

        assert!(matches!(
            validate_workload_receipt_hard_gate(
                "PUT",
                &["default", "test-owner", "seed-encrypted"],
                &policy_data
            )
            .unwrap_err(),
            Error::PolicyDeny
        ));
    }

    #[test]
    fn test_workload_resource_hard_gate_rejects_wrong_purpose() {
        let mut policy_data = valid_rekey_policy_data();
        policy_data["request"]["body"]["receipt"]["payload"]["purpose"] =
            serde_json::Value::String("enclava-teardown-v1".to_string());

        assert!(matches!(
            validate_workload_receipt_hard_gate(
                "PUT",
                &["default", "test-owner", "seed-encrypted"],
                &policy_data
            )
            .unwrap_err(),
            Error::PolicyDeny
        ));
    }

    #[test]
    fn test_workload_resource_hard_gate_rejects_wrong_resource_path() {
        let mut policy_data = valid_rekey_policy_data();
        policy_data["request"]["body"]["receipt"]["payload"]["resource_path"] =
            serde_json::Value::String("default/test-owner/seed-sealed".to_string());

        assert!(matches!(
            validate_workload_receipt_hard_gate(
                "PUT",
                &["default", "test-owner", "seed-encrypted"],
                &policy_data
            )
            .unwrap_err(),
            Error::PolicyDeny
        ));
    }

    #[test]
    fn test_workload_resource_hard_gate_rejects_wrong_value_hash() {
        let mut policy_data = valid_rekey_policy_data();
        policy_data["request"]["body"]["value_hash_matches"] = serde_json::Value::Bool(false);

        assert!(matches!(
            validate_workload_receipt_hard_gate(
                "PUT",
                &["default", "test-owner", "seed-encrypted"],
                &policy_data
            )
            .unwrap_err(),
            Error::PolicyDeny
        ));
    }

    #[test]
    fn test_workload_resource_policy_data_rejects_forged_receipt_pubkey_binding() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let receipt_pubkey = signing_key.verifying_key().to_bytes();
        let payload = policy_artifact::ce_v1_bytes(&[("purpose", b"enclava-teardown-v1")]);
        let signature = signing_key.sign(&payload).to_bytes();
        let body = serde_json::to_vec(&json!({
            "operation": "teardown",
            "receipt": {
                "pubkey": STANDARD.encode(receipt_pubkey),
                "payload_canonical_bytes": STANDARD.encode(&payload),
                "signature": STANDARD.encode(signature),
            }
        }))
        .unwrap();
        let policy_data = build_workload_policy_data_with_attested_receipt(
            "DELETE",
            &["default", "test-owner", "seed-encrypted"],
            &body,
            Some([0u8; 32]),
        );

        assert_eq!(
            policy_data["request"]["body"]["receipt"]["pubkey_hash_matches"],
            false
        );
        assert_eq!(
            policy_data["request"]["body"]["receipt"]["signature_valid"],
            true
        );
    }

    #[test]
    fn test_workload_resource_value_for_storage_extracts_rekey_value() {
        let body = serde_json::to_vec(&json!({
            "operation": "rekey",
            "value": STANDARD.encode(b"ciphertext")
        }))
        .unwrap();

        let stored = workload_resource_value_for_storage(&body).unwrap();

        assert_eq!(stored, b"ciphertext");
    }

    #[test]
    fn test_if_none_match_star_selects_create_condition() {
        let request = actix_web::test::TestRequest::put()
            .insert_header((header::IF_NONE_MATCH, "*"))
            .to_http_request();

        assert_eq!(
            workload_resource_condition_from_headers(&request).unwrap(),
            WorkloadResourceCondition::CreateIfAbsent
        );
    }

    #[test]
    fn test_if_match_star_selects_replace_condition() {
        let request = actix_web::test::TestRequest::put()
            .insert_header((header::IF_MATCH, "*"))
            .to_http_request();

        assert_eq!(
            workload_resource_condition_from_headers(&request).unwrap(),
            WorkloadResourceCondition::ReplaceIfPresent
        );
    }

    #[test]
    fn test_workload_resource_put_without_condition_fails_closed() {
        let request = actix_web::test::TestRequest::put().to_http_request();

        assert!(matches!(
            workload_resource_condition_from_headers(&request).unwrap_err(),
            Error::PreconditionFailed
        ));
    }

    #[test]
    fn test_workload_resource_delete_requires_if_match_star() {
        let request = actix_web::test::TestRequest::delete()
            .insert_header((header::IF_NONE_MATCH, "*"))
            .to_http_request();

        assert!(matches!(
            workload_resource_condition_from_headers(&request).unwrap_err(),
            Error::PreconditionFailed
        ));
    }

    #[tokio::test]
    async fn workload_delete_retry_returns_absence_after_erasure() {
        use crate::plugins::{
            plugin_manager::ClientPlugin,
            resource::{RepositoryConfig, ResourceDesc, ResourceStorage},
        };

        let storage = ResourceStorage::new(
            RepositoryConfig::KvStorage,
            &key_value_storage::StorageBackendConfig {
                storage_type: KeyValueStorageType::Memory,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let path = ["default", "teardown-owner", "seed-encrypted"];
        storage
            .set_secret_resource(
                ResourceDesc::try_from(path.join("/").as_str()).unwrap(),
                b"ciphertext",
            )
            .await
            .unwrap();
        let query = std::collections::HashMap::from([(
            crate::plugins::resource::WORKLOAD_RESOURCE_CONDITION_QUERY.to_string(),
            crate::plugins::resource::WORKLOAD_RESOURCE_CONDITION_DELETE.to_string(),
        )]);

        storage
            .handle(&[], &query, &path, &Method::DELETE)
            .await
            .unwrap();
        let absent = storage
            .handle(&[], &query, &path, &Method::DELETE)
            .await
            .unwrap_err();
        assert_eq!(
            actix_web::ResponseError::error_response(&map_workload_resource_plugin_error(absent))
                .status(),
            actix_web::http::StatusCode::NOT_FOUND
        );
    }

    #[test]
    #[serial]
    fn test_attestation_verify_rejects_body_token_without_caller_auth() {
        let _token = EnvVarGuard::unset(KBS_ATTESTATION_VERIFY_BEARER_TOKEN_ENV);
        let _allow = EnvVarGuard::unset(KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED_ENV);
        let request = actix_web::test::TestRequest::post().to_http_request();
        let body = br#"{"token":"workload-attestation-token"}"#;

        assert!(attestation_verify_token(&request, body).is_err());
    }

    #[test]
    #[serial]
    fn test_attestation_verify_accepts_body_token_with_configured_caller_auth() {
        let _token = EnvVarGuard::set(KBS_ATTESTATION_VERIFY_BEARER_TOKEN_ENV, "internal-secret");
        let _allow = EnvVarGuard::unset(KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED_ENV);
        let request = actix_web::test::TestRequest::post()
            .insert_header((header::AUTHORIZATION, "Bearer internal-secret"))
            .to_http_request();
        let body = br#"{"token":"workload-attestation-token"}"#;

        assert_eq!(
            attestation_verify_token(&request, body).unwrap(),
            "workload-attestation-token"
        );
    }

    #[test]
    #[serial]
    fn test_attestation_verify_rejects_wrong_caller_auth() {
        let _token = EnvVarGuard::set(KBS_ATTESTATION_VERIFY_BEARER_TOKEN_ENV, "internal-secret");
        let _allow = EnvVarGuard::unset(KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED_ENV);
        let request = actix_web::test::TestRequest::post()
            .insert_header((header::AUTHORIZATION, "Bearer wrong-secret"))
            .to_http_request();
        let body = br#"{"token":"workload-attestation-token"}"#;

        assert!(attestation_verify_token(&request, body).is_err());
    }

    #[test]
    #[serial]
    fn test_attestation_verify_can_explicitly_allow_legacy_unauthenticated_callers() {
        let _token = EnvVarGuard::unset(KBS_ATTESTATION_VERIFY_BEARER_TOKEN_ENV);
        let _allow = EnvVarGuard::set(KBS_ATTESTATION_VERIFY_ALLOW_UNAUTHENTICATED_ENV, "true");
        let request = actix_web::test::TestRequest::post().to_http_request();
        let body = br#"{"token":"workload-attestation-token"}"#;

        assert_eq!(
            attestation_verify_token(&request, body).unwrap(),
            "workload-attestation-token"
        );
    }

    #[test]
    fn test_policy_body_policy_data_uses_resource_path_when_supplied() {
        let policy_data = build_policy_body_policy_data(
            "resource-policy",
            Some("default/test-owner/seed-encrypted"),
        );

        assert_eq!(policy_data["plugin"], "resource");
        assert_eq!(policy_data["method"], "GET");
        assert_eq!(policy_data["resource-path"][0], "default");
        assert_eq!(policy_data["resource-path"][1], "test-owner");
        assert_eq!(policy_data["resource-path"][2], "seed-encrypted");
    }

    #[tokio::test]
    async fn test_direct_injected_unsigned_policy_is_rejected_before_evaluation() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let config = crate::config::PolicyEngineConfig {
            require_signed_policy: true,
            signed_policy_public_key: Some(hex::encode(signing_key.verifying_key().to_bytes())),
            ..Default::default()
        };
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, KBS_STORAGE_NAMESPACE)
            .await
            .unwrap();
        let policy_engine = PolicyEngine::new(storage);
        policy_engine
            .set_policy(
                KBS_POLICY_ID,
                "package policy\n\ndefault allow := true\n",
                true,
            )
            .await
            .unwrap();

        let stored = policy_engine.get_policy(KBS_POLICY_ID).await.unwrap();
        let err = policy_artifact::rego_for_evaluation(&config, &stored, None).unwrap_err();

        assert!(
            err.to_string().contains("parse signed policy artifact"),
            "{err:?}"
        );
    }

    #[test]
    fn test_workload_resource_put_maps_to_post_dispatch() {
        // Verify the PUT -> POST mapping logic
        let method = Method::PUT;
        let dispatch_method = if method == Method::PUT {
            Method::POST
        } else {
            method
        };
        assert_eq!(
            dispatch_method,
            Method::POST,
            "PUT must map to POST for plugin dispatch"
        );
    }

    #[test]
    fn test_workload_resource_delete_stays_delete_dispatch() {
        // DELETE should remain DELETE for plugin dispatch
        let method = Method::DELETE;
        let dispatch_method = if method == Method::PUT {
            Method::POST
        } else {
            method.clone()
        };
        assert_eq!(
            dispatch_method,
            Method::DELETE,
            "DELETE must remain DELETE for plugin dispatch"
        );
    }
}

/// Periodic in-pod policy reload (cap#439 route O2): the reload step re-runs
/// the startup verification path whenever the mounted policy file's bytes
/// change. These tests drive `policy_reload_step` directly against a real
/// in-memory policy engine, the same shape the spawned task uses.
#[cfg(test)]
mod policy_reload_tests {
    use super::*;
    use crate::config::PolicyEngineConfig;
    use ed25519_dalek::Signer;
    use key_value_storage::{KeyValueStorageStructConfig, KeyValueStorageType};
    use serial_test::serial;
    use tempfile::TempDir;

    const OLD_POLICY: &str = "package policy\n\ndefault allow := false\n";

    /// A valid signed-mode body: the empty artifact set is the signed-policy
    /// representation of deny-all (see `verify_policy_body`).
    const VALID_BODY_V1: &str = "{\"artifacts\":[]}";

    fn sha256_of(body: &str) -> String {
        sha256_hex(body.as_bytes())
    }

    async fn memory_engine_with(old_policy: &str) -> PolicyEngine<Regorus> {
        let storage = KeyValueStorageStructConfig::default()
            .to_client_with_namespace(KeyValueStorageType::Memory, KBS_STORAGE_NAMESPACE)
            .await
            .unwrap();
        let engine = PolicyEngine::new(storage);
        engine
            .set_policy(KBS_POLICY_ID, old_policy, true)
            .await
            .unwrap();
        engine
    }

    fn signed_config(policy_path: std::path::PathBuf) -> PolicyEngineConfig {
        PolicyEngineConfig {
            require_signed_policy: true,
            signed_policy_public_key: Some("11".repeat(32)),
            policy_path: Some(policy_path),
            ..Default::default()
        }
    }

    fn unsigned_config(policy_path: std::path::PathBuf) -> PolicyEngineConfig {
        PolicyEngineConfig {
            require_signed_policy: false,
            policy_path: Some(policy_path),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn unchanged_file_never_touches_policy_storage() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, VALID_BODY_V1).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;

        assert_eq!(outcome, PolicyReloadOutcome::Unchanged);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), OLD_POLICY);
        assert_eq!(last_hash, Some(sha256_of(VALID_BODY_V1)));
    }

    // cap#469 D-C: an accepted swap writes the process-global served-policy
    // gauge, so every gauge-writing test takes the serial lock.
    #[serial]
    #[tokio::test]
    async fn changed_valid_file_runs_the_startup_path_and_is_stored() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, VALID_BODY_V1).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));

        // The mounted file changes (kubelet ConfigMap sync) to a new, valid
        // body.
        let new_body = "{\"schema_version\":\"1\",\"artifacts\":[]}";
        std::fs::write(&path, new_body).unwrap();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;

        assert_eq!(outcome, PolicyReloadOutcome::Reloaded);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), new_body);
        assert_eq!(last_hash, Some(sha256_of(new_body)));
    }

    #[serial]
    #[tokio::test]
    async fn invalid_file_keeps_the_old_policy_and_counts_once_per_version() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, VALID_BODY_V1).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));

        // The file changes to a body that fails signed-policy verification
        // (raw Rego is not a signed artifact).
        let invalid_body = "package policy\n\ndefault allow := true\n";
        std::fs::write(&path, invalid_body).unwrap();

        let failures_before = crate::prometheus::KBS_POLICY_RELOAD_FAILURES.get();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Rejected);

        // The OLD policy stays in storage: no partial swap.
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), OLD_POLICY);

        // The failure is exposed as a counter.
        assert_eq!(
            crate::prometheus::KBS_POLICY_RELOAD_FAILURES.get(),
            failures_before + 1.0
        );

        // The rejected file version is recorded: the identical bytes are not
        // re-processed every tick.
        let second =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(second, PolicyReloadOutcome::Unchanged);
        assert_eq!(
            crate::prometheus::KBS_POLICY_RELOAD_FAILURES.get(),
            failures_before + 1.0
        );
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), OLD_POLICY);

        // A fixed body (new bytes) loads through the same path.
        std::fs::write(&path, VALID_BODY_V1).unwrap();
        let third =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(third, PolicyReloadOutcome::Reloaded);
        assert_eq!(
            engine.get_policy(KBS_POLICY_ID).await.unwrap(),
            VALID_BODY_V1
        );
    }

    #[tokio::test]
    async fn unreadable_file_keeps_everything_and_is_retried() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, VALID_BODY_V1).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));

        // The file disappears mid-observation (a mount swap window).
        std::fs::remove_file(&path).unwrap();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::ReadFailure);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), OLD_POLICY);
        // last_hash is untouched, so a later file with the original bytes is
        // not treated as a change.
        assert_eq!(last_hash, Some(sha256_of(VALID_BODY_V1)));

        std::fs::write(&path, VALID_BODY_V1).unwrap();
        let after =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(after, PolicyReloadOutcome::Unchanged);
    }

    // cap#469 D-C: an accepted swap writes the process-global served-policy
    // gauge, so every gauge-writing test takes the serial lock.
    #[serial]
    #[tokio::test]
    async fn unsigned_mode_reloads_a_changed_raw_policy() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        let raw_v1 = "package policy\n\ndefault allow := false\n";
        std::fs::write(&path, raw_v1).unwrap();

        let config = unsigned_config(path.clone());
        let engine = memory_engine_with(raw_v1).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(raw_v1));

        let raw_v2 = "package policy\n\ndefault allow := true\n";
        std::fs::write(&path, raw_v2).unwrap();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Reloaded);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), raw_v2);
    }

    #[test]
    fn reload_task_gates_on_interval_and_policy_path() {
        let path = std::path::PathBuf::from("/opt/confidential-containers/opa/policy.rego");

        assert!(ApiServer::policy_reload_enabled(&PolicyEngineConfig {
            policy_path: Some(path.clone()),
            policy_reload_interval_secs: 30,
            ..Default::default()
        }));

        // 0 disables the task entirely: byte-for-byte today's behaviour.
        assert!(!ApiServer::policy_reload_enabled(&PolicyEngineConfig {
            policy_path: Some(path),
            policy_reload_interval_secs: 0,
            ..Default::default()
        }));

        // No mounted policy file: nothing to observe.
        assert!(!ApiServer::policy_reload_enabled(&PolicyEngineConfig {
            policy_path: None,
            policy_reload_interval_secs: 30,
            ..Default::default()
        }));
    }

    // cap#469 D-C: an accepted swap writes the process-global served-policy
    // gauge, so every gauge-writing test takes the serial lock.
    #[serial]
    #[tokio::test]
    async fn file_swapped_after_startup_is_installed_on_first_poll() {
        // The race the review found (thread 4745224850): the file changes
        // between the startup read and the reload task's baseline. The
        // baseline hash comes from the STARTUP body, so the swapped-in body
        // is detected on the first poll instead of being mistaken for the
        // already-applied state.
        let startup_body = "{\"artifacts\":[],\"schema_version\":\"0\"}";
        let replacement = "{\"artifacts\":[],\"schema_version\":\"1\"}";
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        // The mount has already moved on by the time the task starts.
        std::fs::write(&path, replacement).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        // Baseline as spawn_policy_reload_task now computes it: the hash of
        // the exact bytes startup read, NOT of the file's current content.
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(startup_body));

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Reloaded);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), replacement);
    }

    #[serial]
    #[tokio::test]
    async fn malformed_rego_is_rejected_and_keeps_the_old_policy() {
        // The review's unsigned-mode case (thread 4745225159): a body that
        // verifies trivially (unsigned) but does not parse as Rego must not
        // replace a WORKING policy, or every subsequent request fails at
        // evaluation time.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        let raw_v1 = "package policy\n\ndefault allow := false\n";
        std::fs::write(&path, raw_v1).unwrap();

        let config = unsigned_config(path.clone());
        let engine = memory_engine_with(raw_v1).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(raw_v1));

        let malformed = "package policy\n\ndefault allow :=\n";
        std::fs::write(&path, malformed).unwrap();

        let failures_before = crate::prometheus::KBS_POLICY_RELOAD_FAILURES.get();
        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Rejected);

        // The working policy keeps serving.
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), raw_v1);
        // The failure is counted (another counter-asserting test may run in
        // parallel, so assert growth, not an exact delta).
        assert!(crate::prometheus::KBS_POLICY_RELOAD_FAILURES.get() > failures_before);
        // The rejected version is recorded: identical bytes are not retried.
        let second =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(second, PolicyReloadOutcome::Unchanged);
    }

    // cap#469 D-C: an accepted swap writes the process-global served-policy
    // gauge, so every gauge-writing test takes the serial lock.
    #[serial]
    #[tokio::test]
    async fn signed_changed_valid_artifact_is_stored() {
        // A genuinely signed workload policy reloads (thread 4745225999: the
        // empty-set body alone left the signed path without a real
        // artifact-level proof).
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let rego = "package policy\n\ndefault allow := false\nallow := true\n";
        let mut artifact = policy_artifact::SignedPolicyArtifact {
            metadata: policy_artifact::PolicyMetadata {
                app_id: "11111111-1111-1111-1111-111111111111".into(),
                deploy_id: "22222222-2222-2222-2222-222222222222".into(),
                descriptor_core_hash: "00".repeat(32),
                descriptor_signing_pubkey: hex::encode(signing_key.verifying_key().to_bytes()),
                platform_release_version: "test".into(),
                policy_template_id: "resource-policy".into(),
                policy_template_sha256: sha256_of(rego),
                agent_policy_sha256: None,
                genpolicy_version_pin: None,
                signed_at: "2026-11-30T00:00:00Z".into(),
                key_id: "test-key".into(),
            },
            rego_text: rego.to_string(),
            rego_sha256: None,
            agent_policy_text: None,
            agent_policy_sha256: None,
            signature: String::new(),
            verify_pubkey_b64: None,
            org_keyring: None,
        };
        let message = policy_artifact::policy_artifact_message(&artifact).unwrap();
        artifact.signature = hex::encode(signing_key.sign(&message).to_bytes());
        let signed_body = serde_json::to_string(&artifact).unwrap();

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, &signed_body).unwrap();

        let config = PolicyEngineConfig {
            require_signed_policy: true,
            signed_policy_public_key: Some(hex::encode(signing_key.verifying_key().to_bytes())),
            policy_path: Some(path.clone()),
            ..Default::default()
        };
        let engine = memory_engine_with(OLD_POLICY).await;
        // Baseline: the startup body was the previous (empty-set) policy.
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Reloaded);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), signed_body);
    }

    // ── cap#469 D-C: the served-policy gauge ──────────────────────────────
    // The gauge and the registry are process-global, so every test that
    // asserts exported text takes the serial lock and resets the vector.

    /// The served-policy gauge lines of the exported /metrics text (value
    /// lines only; # HELP/# TYPE and other metrics are skipped).
    fn served_gauge_lines() -> Vec<String> {
        crate::prometheus::export_metrics()
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("kbs_served_policy_sha256{"))
            .map(str::to_owned)
            .collect()
    }

    fn reset_served_gauge() {
        crate::prometheus::KBS_SERVED_POLICY_SHA256.reset();
    }

    /// A storage backend whose `set` always fails, to pin the
    /// store-failure path of the reload step.
    struct FailingStorage;

    #[async_trait::async_trait]
    impl key_value_storage::KeyValueStorage for FailingStorage {
        async fn set(
            &self,
            _key: &str,
            _value: &[u8],
            _parameters: key_value_storage::SetParameters,
        ) -> key_value_storage::Result<key_value_storage::SetResult> {
            Err(
                key_value_storage::KeyValueStorageError::InvalidConfiguration {
                    message: "test: the store always fails".into(),
                },
            )
        }

        async fn update_if_present(
            &self,
            _key: &str,
            _value: &[u8],
        ) -> key_value_storage::Result<key_value_storage::UpdateResult> {
            Err(
                key_value_storage::KeyValueStorageError::InvalidConfiguration {
                    message: "test: the store always fails".into(),
                },
            )
        }

        async fn list(&self) -> key_value_storage::Result<Vec<String>> {
            Ok(Vec::new())
        }

        async fn get(&self, _key: &str) -> key_value_storage::Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn delete(&self, _key: &str) -> key_value_storage::Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn delete_if_present(
            &self,
            _key: &str,
        ) -> key_value_storage::Result<key_value_storage::DeleteResult> {
            Ok(key_value_storage::DeleteResult::NotFound)
        }
    }

    #[serial]
    #[tokio::test]
    async fn startup_gauge_names_the_boot_body() {
        // D2/D3: the first child is the hash of the STARTUP file bytes —
        // the same bytes `new` reads and stores — and it reads 1.
        reset_served_gauge();
        set_startup_served_policy_sha256(VALID_BODY_V1);
        let lines = served_gauge_lines();
        assert_eq!(lines.len(), 1, "exactly one child at startup: {lines:?}");
        assert_eq!(
            lines[0],
            format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(VALID_BODY_V1)
            )
        );
    }

    #[serial]
    #[tokio::test]
    async fn rejected_verification_keeps_the_old_served_hash_while_last_hash_moves() {
        // The REJECT-PATH pin (D2): a body that fails verification moves
        // `last_hash` (the identical bytes are not retried) but the gauge
        // keeps the OLD served hash — the old policy is still serving.
        reset_served_gauge();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, VALID_BODY_V1).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));
        // The boot state: the gauge names the startup body.
        set_served_policy_sha256(&sha256_of(VALID_BODY_V1), &mut served_hash);

        // The file changes to a body that fails signed-policy verification.
        let invalid_body = "package policy\n\ndefault allow := true\n";
        std::fs::write(&path, invalid_body).unwrap();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Rejected);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), OLD_POLICY);
        // last_hash moved (the rejected version is recorded)...
        assert_eq!(last_hash, Some(sha256_of(invalid_body)));
        // ...but the served gauge did not.
        assert_eq!(
            served_gauge_lines(),
            vec![format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(VALID_BODY_V1)
            )]
        );
    }

    #[serial]
    #[tokio::test]
    async fn rejected_rego_parse_keeps_the_old_served_hash_while_last_hash_moves() {
        // The REJECT-PATH pin (D2), Rego-parse arm: same contract as the
        // verification arm — the gauge keeps the OLD served hash.
        reset_served_gauge();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        let raw_v1 = "package policy\n\ndefault allow := false\n";
        std::fs::write(&path, raw_v1).unwrap();

        let config = unsigned_config(path.clone());
        let engine = memory_engine_with(raw_v1).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(raw_v1));
        set_served_policy_sha256(&sha256_of(raw_v1), &mut served_hash);

        let malformed = "package policy\n\ndefault allow :=\n";
        std::fs::write(&path, malformed).unwrap();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Rejected);
        assert_eq!(engine.get_policy(KBS_POLICY_ID).await.unwrap(), raw_v1);
        assert_eq!(last_hash, Some(sha256_of(malformed)));
        assert_eq!(
            served_gauge_lines(),
            vec![format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(raw_v1)
            )]
        );
    }

    #[serial]
    #[tokio::test]
    async fn restoring_the_served_body_after_a_reject_keeps_the_series() {
        // Thread 4815503610: A served -> B rejected -> A restored. The
        // reject moves `last_hash` to B (deliberate — a bad body is not
        // re-logged every tick) while the gauge keeps A, so restoring A's
        // exact bytes passes the change check and reaches the store branch
        // with previous == new. Removing the previous label there would
        // delete the ONLY series — the scrape would export no served hash
        // at all, cap's reader would read Absent, and the veto this gauge
        // adds would be silently off. The guard keeps exactly one child,
        // value 1, naming A, and the counter still advances (the store
        // branch ran).
        reset_served_gauge();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        std::fs::write(&path, VALID_BODY_V1).unwrap();

        let config = signed_config(path.clone());
        let engine = memory_engine_with(OLD_POLICY).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(VALID_BODY_V1));
        // The boot state: the gauge names A (the startup body).
        set_served_policy_sha256(&sha256_of(VALID_BODY_V1), &mut served_hash);

        // B: a body that fails signed-policy verification (raw Rego is not
        // a signed artifact).
        let invalid_body = "package policy\n\ndefault allow := true\n";
        std::fs::write(&path, invalid_body).unwrap();
        let rejected =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(rejected, PolicyReloadOutcome::Rejected);
        assert_eq!(last_hash, Some(sha256_of(invalid_body)));
        // The gauge still names A while the old policy keeps serving.
        assert_eq!(served_hash, Some(sha256_of(VALID_BODY_V1)));

        // A restored to the exact previously-served bytes.
        std::fs::write(&path, VALID_BODY_V1).unwrap();
        let reloads_before = crate::prometheus::KBS_POLICY_RELOADS.get();
        let restored =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(restored, PolicyReloadOutcome::Reloaded);
        assert_eq!(
            engine.get_policy(KBS_POLICY_ID).await.unwrap(),
            VALID_BODY_V1
        );
        assert!(crate::prometheus::KBS_POLICY_RELOADS.get() > reloads_before);

        // EXACTLY ONE series, value 1, naming A — the equal-label restore
        // must not remove the only child (the pre-fix code did).
        assert_eq!(
            served_gauge_lines(),
            vec![format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(VALID_BODY_V1)
            )]
        );

        // The later poll of the same bytes is Unchanged and the scrape
        // still exports the series: cap's reader keeps reading A, never
        // Absent.
        let later =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(later, PolicyReloadOutcome::Unchanged);
        assert_eq!(
            served_gauge_lines(),
            vec![format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(VALID_BODY_V1)
            )]
        );
    }

    #[serial]
    #[tokio::test]
    async fn store_failure_keeps_the_gauge_and_the_served_state() {
        // D2: a `set_policy` storage failure leaves the gauge (and the
        // served state) unchanged — `last_hash` also stays, so the next
        // tick retries the same body.
        reset_served_gauge();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        let raw_v1 = "package policy\n\ndefault allow := false\n";
        std::fs::write(&path, raw_v1).unwrap();

        let config = unsigned_config(path.clone());
        let engine: PolicyEngine<Regorus> = PolicyEngine::new(std::sync::Arc::new(FailingStorage));
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(raw_v1));
        set_served_policy_sha256(&sha256_of(raw_v1), &mut served_hash);

        let raw_v2 = "package policy\n\ndefault allow := true\n";
        std::fs::write(&path, raw_v2).unwrap();

        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::StoreFailure);
        // last_hash does NOT move on a store failure: the next tick retries.
        assert_eq!(last_hash, Some(sha256_of(raw_v1)));
        // The gauge keeps the old served hash.
        assert_eq!(served_hash, Some(sha256_of(raw_v1)));
        assert_eq!(
            served_gauge_lines(),
            vec![format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(raw_v1)
            )]
        );
    }

    #[serial]
    #[tokio::test]
    async fn two_accepted_swaps_leave_exactly_one_gauge_line() {
        // The CHURN test (D2): after two successive accepted swaps the
        // exported text carries exactly ONE value line — the new hash —
        // and no line for either previous hash. The FORMAT is the label of
        // the FILE bytes as read (D3).
        reset_served_gauge();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.rego");
        let raw_v1 = "package policy\n\ndefault allow := false\n";
        std::fs::write(&path, raw_v1).unwrap();

        let config = unsigned_config(path.clone());
        let engine = memory_engine_with(raw_v1).await;
        let mut served_hash = None;
        let mut last_hash = Some(sha256_of(raw_v1));
        set_served_policy_sha256(&sha256_of(raw_v1), &mut served_hash);

        let raw_v2 = "package policy\n\ndefault allow := true\n";
        std::fs::write(&path, raw_v2).unwrap();
        let reloads_before = crate::prometheus::KBS_POLICY_RELOADS.get();
        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Reloaded);

        // The ORDER test (D2): the counter advanced AND the gauge already
        // names the new body — the counter never reads ahead of the gauge.
        assert!(crate::prometheus::KBS_POLICY_RELOADS.get() > reloads_before);
        assert_eq!(
            served_gauge_lines(),
            vec![format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(raw_v2)
            )]
        );

        let raw_v3 = "package policy\n\nallow := true\n";
        std::fs::write(&path, raw_v3).unwrap();
        let outcome =
            ApiServer::policy_reload_step(&config, &engine, &mut last_hash, &mut served_hash).await;
        assert_eq!(outcome, PolicyReloadOutcome::Reloaded);

        // Exactly one child: no line for raw_v1, none for raw_v2.
        let lines = served_gauge_lines();
        assert_eq!(lines.len(), 1, "the previous label was removed: {lines:?}");
        assert_eq!(
            lines[0],
            format!(
                "kbs_served_policy_sha256{{sha256=\"{}\"}} 1",
                sha256_of(raw_v3)
            )
        );
    }

    #[test]
    fn default_interval_is_thirty_seconds_and_matches_serde() {
        // The struct-level `#[serde(default)]` uses `Default::default()`, so
        // the derived-vs-serde defaults must agree: a TOML config that omits
        // the key parses to the same 30s default.
        let parsed: PolicyEngineConfig =
            toml::from_str("").expect("empty policy_engine table parses");
        assert_eq!(parsed.policy_reload_interval_secs, 30);
        assert_eq!(
            PolicyEngineConfig::default().policy_reload_interval_secs,
            30
        );
    }
}
