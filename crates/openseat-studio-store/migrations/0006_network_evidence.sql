-- The newest network test of each backend that is a cluster (part 36). Another
-- test takes the place of what was there. `result` is JSON: every attempt of
-- the canaries, and how it went. `cluster_id` tells one cluster from another.
CREATE TABLE network_evidence (
    backend TEXT PRIMARY KEY,
    recorded_at BIGINT NOT NULL,
    result TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    cluster_version TEXT NOT NULL,
    cni TEXT NOT NULL,
    policy_digest TEXT NOT NULL
);
