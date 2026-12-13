// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:App
// SPDX-License-Identifier: Apache-2.0

//! App addresses follow the organization's domain.
//!
//! An app instance's address is a FUNCTION of its org's domain:
//! `{app}.{env}.{org_domain}`, with the BFF form `bff.` in front of it.
//! The instance stores the address it was given at install. When the org's
//! domain changes, that stored string no longer equals what the rule
//! produces, so the instance must be re-addressed.
//!
//! The owner of the domain change is Sentin8:Sys, which emits
//! `sentin8:sys:org:updated` on the `sys` stream carrying the org's new
//! domain and the ids of its environments. This module consumes that event
//! and repairs every `default`-addressed instance of the org. A `custom`
//! address is the operator's own verified choice and is never rewritten.
//!
//! Tenant isolation is preserved by construction: App's database role is
//! NOBYPASSRLS, so the repair runs with ONE OF THE ORG'S OWN ENVIRONMENTS
//! as its tenant context. Under that context the org's environments and app
//! instances are visible and nothing outside the org is.

use sqlx::PgPool;
use uuid::Uuid;

/// The stream family Sentin8:Sys publishes lifecycle events on.
pub const SYS_STREAM_FAMILY: &str = "sys";

/// The consumer group App uses for Sys lifecycle events.
pub const SYS_CONSUMER_GROUP: &str = "app-org-domain-repair";

/// The event Sentin8:Sys emits when an organization's record changes.
pub const EVENT_ORG_UPDATED: &str = "sentin8:sys:org:updated";

/// The `sentin8:sys:org:updated` payload fields this repair consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgUpdatedEvent {
    /// The organization whose record changed.
    pub org_id: Uuid,
    /// The org's domain as it stands after the the change.
    pub org_domain: String,
    /// The org's environments, in creation order.
    pub env_ids: Vec<Uuid>,
}

/// Parse a `sentin8:sys:org:updated` payload.
///
/// # Errors
///
/// Returns a message naming the missing or malformed field when the payload
/// is not a usable organization-updated event. An event with no
/// environments is malformed for this consumer's purpose: without one of
/// the org's own environments there is no tenant context to repair under.
pub fn parse_org_updated(payload: &serde_json::Value) -> Result<OrgUpdatedEvent, String> {
    let org_id = payload
        .get("org_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| "org updated event carries no parsable org_id".to_string())?;
    let org_domain = payload
        .get("org_domain")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .ok_or_else(|| "org updated event carries no org_domain".to_string())?
        .to_string();
    let env_ids: Vec<Uuid> = payload
        .get("env_ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                .collect()
        })
        .ok_or_else(|| "org updated event carries no env_ids".to_string())?;
    if env_ids.is_empty() {
        return Err("org updated event carries an empty env_ids".to_string());
    }
    Ok(OrgUpdatedEvent {
        org_id,
        org_domain,
        env_ids,
    })
}

/// The addresses an instance SHOULD hold for the org's current domain.
///
/// The app label is the instance's own: its `subdomain` when the operator
/// chose one, otherwise its `app_slug`. This is the same rule the install
/// path uses, so a repaired address is byte-identical to a freshly
/// installed one.
pub fn expected_addresses(app_label: &str, env_slug: &str, org_domain: &str) -> (String, String) {
    let hostname = format!("{app_label}.{env_slug}.{org_domain}");
    let bff = format!("bff.{hostname}");
    (hostname, bff)
}

/// One app instance as the repair needs to see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceAddress {
    /// The instance row id.
    pub id: Uuid,
    /// The environment the instance belongs to.
    pub env_id: Uuid,
    /// The address label: `subdomain` when set, else `app_slug`.
    pub app_label: String,
    /// The address stored at install.
    pub hostname: String,
    /// The BFF address stored at install.
    pub bff_hostname: String,
}

/// The outcome of repairing one instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    /// The stored addresses already match the rule; nothing changed.
    AlreadyCorrect,
    /// The stored addresses were rewritten to the current domain.
    Rewritten,
}

/// Rewrite one instance's stored addresses, in the caller's transaction and
/// under the caller's already-set tenant context.
///
/// The rewrite is conditional on the row still holding the addresses that
/// were read, so a concurrent writer (the install path, an operator) is
/// never overwritten: if the row moved underneath the repair, the repair
/// leaves it alone and the next sweep re-evaluates it.
async fn rewrite_instance(
    tx: &mut sqlx::PgConnection,
    instance: &InstanceAddress,
    expected: &(String, String),
) -> Result<RepairOutcome, sqlx::Error> {
    let rows = sqlx::query(
        r#"UPDATE sys.app_instances
           SET hostname = $3, sentin8_bff_hostname = $4, updated_at = now()
           WHERE id = $1
             AND env_id = $2
             AND hostname = $5
             AND sentin8_bff_hostname = $6
             AND domain_type = 'default'"#,
    )
    .bind(instance.id)
    .bind(instance.env_id)
    .bind(&expected.0)
    .bind(&expected.1)
    .bind(&instance.hostname)
    .bind(&instance.bff_hostname)
    .execute(&mut *tx)
    .await?;
    Ok(if rows.rows_affected() == 1 {
        RepairOutcome::Rewritten
    } else {
        RepairOutcome::AlreadyCorrect
    })
}

/// One instance the repair moved, with the addresses it now holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedInstance {
    /// The instance row id.
    pub id: Uuid,
    /// The environment the instance belongs to (its tenant context).
    pub env_id: Uuid,
    /// The address now stored.
    pub hostname: String,
    /// The BFF address now stored.
    pub bff_hostname: String,
}

/// Repair every `default`-addressed instance of an organization's
/// environment, under that environment's tenant context.
///
/// Reads each instance, computes the address the org's current domain
/// implies, and rewrites the rows that differ. Returns the instances whose
/// addresses changed, each with its own environment so the caller can
/// re-register its certificates under that tenant.
pub async fn repair_env(
    pool: &PgPool,
    env_id: Uuid,
    org_id: Uuid,
    org_domain: &str,
) -> Result<Vec<MovedInstance>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // The org's OWN environment is the tenant context: one of its envs
    // makes the org's rows visible and nothing beyond the org.
    crate::handlers::set_tenant_context(&mut tx, env_id).await;

    let env_slug: String = sqlx::query_scalar("SELECT slug FROM sys.environments WHERE id = $1")
        .bind(env_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(sqlx::Error::RowNotFound)?;

    let instances: Vec<(Uuid, String, String, String)> = sqlx::query_as(
        r#"SELECT id, app_label, hostname, sentin8_bff_hostname
           FROM (
             SELECT id,
                    CASE WHEN subdomain <> '' THEN subdomain ELSE app_slug END AS app_label,
                    hostname, sentin8_bff_hostname
             FROM sys.app_instances
             WHERE env_id = $1 AND org_id = $2 AND status = 'active'
               AND domain_type = 'default'
           ) t"#,
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut changed: Vec<MovedInstance> = Vec::new();
    for (id, app_label, hostname, bff_hostname) in instances {
        let instance = InstanceAddress {
            id,
            env_id,
            app_label: app_label.clone(),
            hostname: hostname.clone(),
            bff_hostname: bff_hostname.clone(),
        };
        let expected = expected_addresses(&app_label, &env_slug, org_domain);
        if instance.hostname == expected.0 && instance.bff_hostname == expected.1 {
            continue;
        }
        if rewrite_instance(&mut tx, &instance, &expected).await? == RepairOutcome::Rewritten {
            changed.push(MovedInstance {
                id,
                env_id,
                hostname: expected.0,
                bff_hostname: expected.1,
            });
        }
    }

    tx.commit().await?;
    Ok(changed)
}

/// Re-register the certificate exposure of the instances whose addresses
/// changed, so the certificate service signs the NEW names and withdraws
/// the old ones. The publisher keeps a per-owner ledger: publishing the
/// new addresses removes exactly the names that owner published before, so
/// no stale name stays signed and none is left behind. A `public` listing
/// keeps the external exposure it was installed with; everything else
/// stays on the platform CA, which is the safe default.
pub async fn republish_exposure(pool: &PgPool, env_id: Uuid, changed: &[MovedInstance]) {
    if changed.is_empty() {
        return;
    }
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "app: exposure re-publish could not open a transaction");
            return;
        }
    };
    crate::handlers::set_tenant_context(&mut tx, env_id).await;
    let visibilities: Vec<(Uuid, String)> = sqlx::query_as(
        r#"SELECT a.id, COALESCE(l.visibility, '')
             FROM sys.app_instances a
             LEFT JOIN sys.store_listings l ON l.id = a.listing_id
             WHERE a.id = ANY($1)"#,
    )
    .bind(changed.iter().map(|m| m.id).collect::<Vec<Uuid>>())
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default();
    drop(tx);

    let valkey_url = std::env::var("VALKEY_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(sentin8::config::service_valkey_url);
    for m in changed {
        let exposure = match visibilities.iter().find(|(id, _)| id == &m.id) {
            Some((_, v)) if v == "public" => sentin8::auth::workload_registry::Exposure::External,
            _ => sentin8::auth::workload_registry::Exposure::Internal,
        };
        let owner = format!("app-instance:{}", m.id);
        let hosts = vec![
            (m.hostname.clone(), exposure),
            (m.bff_hostname.clone(), exposure),
        ];
        if let Err(e) =
            sentin8::auth::workload_registry::publish_exposure(&valkey_url, &owner, &hosts).await
        {
            // The stored address is already correct and the resolver serves
            // the new name; only the certificate map lags, and the next
            // successful publish converges it.
            tracing::warn!(
                error = %e,
                hostname = %m.hostname,
                "app: exposure re-publish failed for a re-addressed instance"
            );
        }
    }
}

/// Consume `sentin8:sys:org:updated` on the `sys` stream and repair the
/// org's app instances when the org's domain has changed.
///
/// Delivery rides the Bus server-sent-events stream, the same transport the
/// listing-metrics listener uses. Each delivered event is parsed; an
/// organization-updated event repairs every environment it names and then
/// re-registers the certificates of the instances that moved. Events that
/// are not organization updates, or that cannot be parsed, are logged and
/// acknowledged so the cursor advances and one bad event never blocks the
/// stream. The listener reconnects on disconnect.
pub struct OrgDomainRepairListener {
    bus: sentin8::bus::client::BusClient,
    pool: PgPool,
}

impl OrgDomainRepairListener {
    /// Build a listener over the given Bus client and the service pool.
    pub fn new(bus: sentin8::bus::client::BusClient, pool: PgPool) -> Self {
        Self { bus, pool }
    }

    /// Handle one delivered event. Exposed for tests and for the safety
    /// sweep, which feed a parsed payload without a live stream.
    pub async fn handle_org_updated(&self, event: &OrgUpdatedEvent) {
        let mut moved: Vec<MovedInstance> = Vec::new();
        for env_id in &event.env_ids {
            match repair_env(&self.pool, *env_id, event.org_id, &event.org_domain).await {
                Ok(changed) => moved.extend(changed),
                Err(e) => tracing::warn!(
                    error = %e,
                    org_id = %event.org_id,
                    env_id = %env_id,
                    "app: org domain repair failed for one environment"
                ),
            }
        }
        let moved_count = moved.len();
        if moved_count != 0 {
            // Each moved instance is re-registered under its OWN
            // environment, so the exposure read stays inside that
            // instance's tenant.
            let mut by_env: std::collections::BTreeMap<Uuid, Vec<MovedInstance>> =
                std::collections::BTreeMap::new();
            for m in moved {
                by_env.entry(m.env_id).or_default().push(m);
            }
            for instances in by_env.into_values() {
                let env_id = instances[0].env_id;
                republish_exposure(&self.pool, env_id, &instances).await;
            }
            tracing::info!(
                count = moved_count,
                org_id = %event.org_id,
                "app: re-addressed app instances after an org domain change"
            );
        }
    }

    /// Run the listener as a long-lived task until the process shuts down.
    pub async fn run(&self) {
        use futures_util::StreamExt;
        const RECONNECT_DELAY: std::time::Duration = std::time::Duration::from_secs(2);
        tracing::info!(
            stream_family = SYS_STREAM_FAMILY,
            consumer_group = SYS_CONSUMER_GROUP,
            "app: org domain repair listener starting"
        );
        loop {
            let resp = match self
                .bus
                .sse_consume_env(
                    SYS_STREAM_FAMILY,
                    SYS_CONSUMER_GROUP,
                    Some(sentin8::config::SYSTEM_ENV_ID),
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "app: sys stream subscribe failed; retrying");
                    tokio::time::sleep(RECONNECT_DELAY).await;
                    continue;
                }
            };
            let mut buffer = String::new();
            let mut stream = resp.bytes_stream();
            while let Some(chunk_result) = stream.next().await {
                let chunk = match chunk_result {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "app: sys stream read error");
                        break;
                    }
                };
                buffer.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(pos) = buffer.find("\n\n") {
                    let event_text = buffer[..pos].to_string();
                    buffer = buffer[pos + 2..].to_string();
                    let data_line = event_text
                        .lines()
                        .find_map(|l| l.strip_prefix("data: "))
                        .unwrap_or("")
                        .to_string();
                    if data_line.is_empty() {
                        continue;
                    }
                    let msg: serde_json::Value = match serde_json::from_str(&data_line) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let message_id = msg["message_id"].as_str().unwrap_or("").to_string();
                    let event_type = msg["event_type"].as_str().unwrap_or("").to_string();
                    if event_type == EVENT_ORG_UPDATED {
                        match parse_org_updated(&msg["payload"]) {
                            Ok(event) => self.handle_org_updated(&event).await,
                            Err(e) => tracing::warn!(
                                error = %e,
                                "app: ignoring a malformed org updated event"
                            ),
                        }
                    }
                    let _ = self
                        .bus
                        .ack_env(
                            SYS_STREAM_FAMILY,
                            SYS_CONSUMER_GROUP,
                            &message_id,
                            Some(sentin8::config::SYSTEM_ENV_ID),
                        )
                        .await;
                }
            }
            tokio::time::sleep(RECONNECT_DELAY).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_addresses_follow_the_address_rule() {
        let (host, bff) = expected_addresses("bank8-ebank", "demo", "loon8.com");
        assert_eq!(host, "bank8-ebank.demo.loon8.com");
        assert_eq!(bff, "bff.bank8-ebank.demo.loon8.com");
    }

    #[test]
    fn a_custom_subdomain_is_the_app_label() {
        let (host, _) = expected_addresses("portal", "demo", "loon8.com");
        assert_eq!(host, "portal.demo.loon8.com");
    }

    #[test]
    fn parse_reads_a_complete_event() {
        let org = Uuid::new_v4();
        let env = Uuid::new_v4();
        let payload = serde_json::json!({
            "org_id": org,
            "org_slug": "loon8",
            "org_display_name": "Loon8",
            "org_domain": "loon8.com",
            "env_ids": [env],
            "status": "active",
        });
        let event = parse_org_updated(&payload).expect("parses");
        assert_eq!(
            event,
            OrgUpdatedEvent {
                org_id: org,
                org_domain: "loon8.com".into(),
                env_ids: vec![env],
            }
        );
    }

    #[test]
    fn parse_rejects_an_event_with_no_environment() {
        // Without one of the org's own environments there is no tenant
        // context to repair under; an empty list must be refused, not
        // silently treated as "nothing to repair".
        let payload = serde_json::json!({
            "org_id": Uuid::new_v4(),
            "org_domain": "loon8.com",
            "env_ids": [],
        });
        assert!(parse_org_updated(&payload).is_err());
    }

    #[test]
    fn parse_rejects_an_event_with_no_domain() {
        let payload = serde_json::json!({
            "org_id": Uuid::new_v4(),
            "org_domain": "   ",
            "env_ids": [Uuid::new_v4()],
        });
        assert!(parse_org_updated(&payload).is_err());
    }

    #[test]
    fn parse_rejects_an_unrelated_payload() {
        assert!(parse_org_updated(&serde_json::json!({ "status": "ok" })).is_err());
    }
}
