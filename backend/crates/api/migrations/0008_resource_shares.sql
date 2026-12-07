-- Phase 9: collaborators on a resource (one owner stays) and ownership transfer.
CREATE TABLE resource_shares (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    resource_type  TEXT NOT NULL CHECK (resource_type IN ('website', 'proxy', 'stack', 'container', 'database', 'mail_domain')),
    resource_key   TEXT NOT NULL,                  -- id as text; container name; mail domain
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role           TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'manager')),
    granted_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    UNIQUE (resource_type, resource_key, user_id)
);
CREATE INDEX resource_shares_user ON resource_shares (user_id, resource_type);

-- shares go with their resource (also when the owner's account cascades the resource away)
CREATE TRIGGER resource_shares_website_gone AFTER DELETE ON websites BEGIN
    DELETE FROM resource_shares WHERE resource_type = 'website' AND resource_key = CAST(OLD.id AS TEXT);
END;
CREATE TRIGGER resource_shares_proxy_gone AFTER DELETE ON proxy_hosts BEGIN
    DELETE FROM resource_shares WHERE resource_type = 'proxy' AND resource_key = CAST(OLD.id AS TEXT);
END;
CREATE TRIGGER resource_shares_stack_gone AFTER DELETE ON docker_stacks BEGIN
    DELETE FROM resource_shares WHERE resource_type = 'stack' AND resource_key = CAST(OLD.id AS TEXT);
END;
CREATE TRIGGER resource_shares_container_gone AFTER DELETE ON docker_containers BEGIN
    DELETE FROM resource_shares WHERE resource_type = 'container' AND resource_key = OLD.container_name;
END;
CREATE TRIGGER resource_shares_database_gone AFTER DELETE ON databases BEGIN
    DELETE FROM resource_shares WHERE resource_type = 'database' AND resource_key = CAST(OLD.id AS TEXT);
END;
CREATE TRIGGER resource_shares_mail_domain_gone AFTER DELETE ON mail_domains BEGIN
    DELETE FROM resource_shares WHERE resource_type = 'mail_domain' AND resource_key = OLD.domain;
END;

INSERT OR IGNORE INTO settings (key, value) VALUES ('owners_can_share', '0');
