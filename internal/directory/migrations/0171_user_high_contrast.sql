-- Per-user high-contrast accessibility preference shared by Webmail and Admin Panel.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS high_contrast TINYINT(1) NOT NULL DEFAULT 0;
