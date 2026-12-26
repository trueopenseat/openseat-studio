
-- Events are added and never changed, but for the cleanup of the retention.
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
WHEN (SELECT cleanup FROM audit_seq) = 0
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;

CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
WHEN (SELECT cleanup FROM audit_seq) = 0
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
