ALTER TABLE servers
    ADD COLUMN consecutive_poll_failures INTEGER NOT NULL DEFAULT 0;
