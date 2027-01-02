-- The home claim that a person got on a cluster: its uid there, and its volume
-- once it had one. Where this is set and the cluster has no claim, the home is
-- missing and nobody gets a new, empty one in its place (HOME-02). Null where
-- there never was one, and on backends that are no cluster.
ALTER TABLE identity_pins ADD COLUMN home_claim TEXT;
ALTER TABLE identity_pins ADD COLUMN home_volume TEXT;
