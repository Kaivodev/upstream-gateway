-- Draft until the ABI v4 freeze gate. The version-two reader accepts this addition.
ALTER TABLE gateway_migrations ADD COLUMN min_reader integer;

CREATE TABLE order_states (
    role text NOT NULL CHECK (role = 'trade'),
    channel text NOT NULL,
    order_id text NOT NULL,
    code text NOT NULL,
    state_schema integer NOT NULL CHECK (state_schema BETWEEN 1 AND 65535),
    version bigint NOT NULL CHECK (version > 0),
    sealed bytea NOT NULL,
    state_sha256 bytea NOT NULL CHECK (octet_length(state_sha256) = 32),
    PRIMARY KEY (role, channel, order_id, code, state_schema, version),
    -- Vault frames a wrapped DEK with a u32 length, then a 12-byte nonce and 16-byte tag.
    CHECK (octet_length(sealed)::bigint -
        (get_byte(sealed,0)::bigint * 16777216 + get_byte(sealed,1) * 65536 +
         get_byte(sealed,2) * 256 + get_byte(sealed,3)) BETWEEN 32 AND 4128)
);
CREATE TRIGGER immutable_order_state BEFORE UPDATE OR DELETE ON order_states
    FOR EACH ROW EXECUTE FUNCTION immutable_record();
INSERT INTO gateway_migrations(version, min_reader) VALUES (3, 2);
