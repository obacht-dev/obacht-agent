-- Domain redirect: a third binding kind next to instance/service and
-- local_port. When redirect_url is non-empty the domain answers every request
-- with a 301 to that URL (validated by internal/redirect). With
-- redirect_preserve_path = 1 the request URI is appended to the target.
ALTER TABLE ingress_bindings ADD COLUMN redirect_url TEXT NOT NULL DEFAULT '';
ALTER TABLE ingress_bindings ADD COLUMN redirect_preserve_path INTEGER NOT NULL DEFAULT 0;
