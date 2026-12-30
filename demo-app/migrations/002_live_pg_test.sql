CREATE INDEX idx_users_email ON users(email);
ALTER TABLE orders ALTER COLUMN amount_cents TYPE TEXT;
