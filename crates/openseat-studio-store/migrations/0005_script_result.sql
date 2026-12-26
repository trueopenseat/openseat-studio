-- What the script of a session type returned for this start. Null where the
-- type has none.
ALTER TABLE session_objects ADD COLUMN script_result TEXT;
