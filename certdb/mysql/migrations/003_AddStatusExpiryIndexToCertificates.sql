-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied

-- Lets the CRL and OCSP revoked/unexpired lookups (status = 'revoked' AND expiry > now) seek instead of scanning every certificate.
CREATE INDEX certificates_status_expiry ON certificates(status, expiry);

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back

DROP INDEX certificates_status_expiry ON certificates;
