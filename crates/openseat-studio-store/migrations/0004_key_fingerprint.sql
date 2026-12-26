-- What tells the keys of the servers apart that this store was served with.
-- Null until the first server of this version has the lease.
ALTER TABLE meta ADD COLUMN key_fingerprint TEXT;
