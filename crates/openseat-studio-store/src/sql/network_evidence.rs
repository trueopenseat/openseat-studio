//! The recorded network tests of the clusters (KINS-04).

use super::migrations::NETWORK_EVIDENCE;
use super::users::{get, json, to_json};
use super::{Engine, db, finish};
use crate::repo::{Events, NetworkTests};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::kubernetes::evidence::NetworkEvidence;
use openseat_studio_types::launcher::BoxFuture;

impl NetworkTests for Engine {
    fn network_evidence(&self, backend: String) -> BoxFuture<'_, Result<Option<NetworkEvidence>>> {
        Box::pin(async move {
            // `check` reads a store that the newest server did not start yet.
            if self.version().await?.is_none_or(|v| v < NETWORK_EVIDENCE) {
                return Ok(None);
            }
            let row = sqlx::query("SELECT * FROM network_evidence WHERE backend = $1")
                .bind(backend)
                .fetch_optional(&self.readers())
                .await
                .map_err(db)?;
            let Some(row) = &row else { return Ok(None) };
            Ok(Some(NetworkEvidence {
                at: Timestamp::from_millis(get(row, "recorded_at")?),
                result: json(row, "result")?,
                cluster_id: get(row, "cluster_id")?,
                cluster_version: get(row, "cluster_version")?,
                cni: get(row, "cni")?,
                policy_digest: get(row, "policy_digest")?,
            }))
        })
    }

    fn record_network_evidence(
        &self,
        backend: String,
        evidence: NetworkEvidence,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            sqlx::query(
                "INSERT INTO network_evidence
                     (backend, recorded_at, result, cluster_id, cluster_version, cni, policy_digest)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (backend) DO UPDATE SET
                     recorded_at = excluded.recorded_at, result = excluded.result,
                     cluster_id = excluded.cluster_id, cluster_version = excluded.cluster_version,
                     cni = excluded.cni, policy_digest = excluded.policy_digest",
            )
            .bind(backend)
            .bind(evidence.at.millis())
            .bind(to_json(&evidence.result)?)
            .bind(evidence.cluster_id)
            .bind(evidence.cluster_version)
            .bind(evidence.cni)
            .bind(evidence.policy_digest)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            finish(tx, events, now).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, NOW};
    use super::*;
    use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
    use openseat_studio_types::kubernetes::evidence::{
        Attempt, Family, Reached, Target, TestResult,
    };

    fn evidence(reached: Reached) -> NetworkEvidence {
        NetworkEvidence {
            at: NOW,
            result: TestResult {
                families: vec![Family::V4, Family::V6],
                attempts: vec![Attempt {
                    target: Target::Metadata,
                    family: Family::V6,
                    address: Some("fd00:ec2::254".parse().unwrap()),
                    reached,
                }],
            },
            cluster_id: "one".into(),
            cluster_version: "v1.33.13+k3s2".into(),
            cni: "calico/3.31".into(),
            policy_digest: "sha256:00".into(),
        }
    }

    fn event(outcome: Outcome) -> Events {
        let kind = AuditKind::BackendNetworkEvidenceRecorded;
        vec![NewAuditEvent::new(kind, Actor::SYSTEM, outcome).about("main")]
    }

    async fn events(store: &Engine) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&store.readers())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_newest_test_of_a_backend_takes_the_place_of_the_one_before() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        let read = async |name: &str| store.network_evidence(name.into()).await.unwrap();
        assert_eq!(read("main").await, None);
        let mut newer = evidence(Reached::Yes);
        newer.at = NOW.plus(std::time::Duration::from_secs(1));
        newer.cluster_id = "two".into();
        newer.cluster_version = "v1.34.0".into();
        newer.cni = "cilium/1.18".into();
        newer.policy_digest = "sha256:01".into();
        for (n, one) in [evidence(Reached::No), newer].into_iter().enumerate() {
            store
                .record_network_evidence("main".into(), one.clone(), event(Outcome::Success), NOW)
                .await
                .unwrap();
            assert_eq!(read("main").await, Some(one));
            assert_eq!(events(&store).await, i64::try_from(n).unwrap() + 1);
        }
        assert_eq!(read("other").await, None);
        store.close().await;
    }

    /// `check` reads a store that the server of this version did not open yet.
    #[tokio::test]
    async fn a_store_from_before_the_records_has_none() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        store
            .seed("DROP TABLE network_evidence; UPDATE schema_version SET version = 5")
            .await
            .unwrap();
        assert_eq!(store.network_evidence("main".into()).await.unwrap(), None);
        store.close().await;
    }
}
