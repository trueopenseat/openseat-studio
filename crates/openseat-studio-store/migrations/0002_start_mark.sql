-- The mark of the start that made the object (DL-354). Null in a row of a
-- version without marks.
ALTER TABLE session_objects ADD COLUMN start_mark TEXT;
