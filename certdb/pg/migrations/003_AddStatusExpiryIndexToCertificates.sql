-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied

-- Lets the CRL revoked/unexpired lookups (status = 'revoked' AND expiry > now) seek instead of scanning every certificate.
-- IF NOT EXISTS lets operators of a busy database build it first with CREATE INDEX CONCURRENTLY.
CREATE INDEX IF NOT EXISTS certificates_status_expiry ON certificates(status, expiry);

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back

DROP INDEX certificates_status_expiry;
