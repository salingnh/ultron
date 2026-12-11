-- Project scheduler failures that the user must be able to see (item 297 follow-up).
--
-- One row per project whose scheduled fire is currently failing: the latest failure and how many
-- scheduler passes in a row have failed. The row is deleted when the schedule next starts a run,
-- when the schedule is disabled and when the project is closed, so this is current state, not a
-- history (the worker log keeps the full error).
-- `message` is a fixed sentence chosen by M02 from the error type, never the exception text.

BEGIN;

CREATE TABLE aegis.project_fire_failure (
    project_id uuid PRIMARY KEY REFERENCES aegis.project(project_id),
    failed_at timestamptz NOT NULL,
    error_class text NOT NULL CHECK (error_class ~ '^[A-Za-z_][A-Za-z0-9_]{0,99}$'),
    message text NOT NULL CHECK (length(message) BETWEEN 1 AND 300),
    consecutive_failures integer NOT NULL CHECK (consecutive_failures >= 1)
);

COMMIT;
