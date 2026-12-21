CREATE TABLE agent_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id INTEGER NOT NULL,
                job_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued', 'in_progress', 'done', 'failed')) DEFAULT 'queued',
                result_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
            );
CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                ip_address TEXT,
                actor_type TEXT NOT NULL DEFAULT 'user',
                event_code TEXT NOT NULL,
                message TEXT NOT NULL,
                meta_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
            );
CREATE TABLE files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                logical_path TEXT NOT NULL,
                size_mb INTEGER NOT NULL,
                owner_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL,
                volume_id INTEGER NOT NULL,
                resource_id INTEGER NOT NULL,
                storage_rel_path TEXT,
                share_enabled INTEGER NOT NULL DEFAULT 0,
                share_uuid TEXT,
                status TEXT NOT NULL CHECK(status IN ('pending_upload', 'active', 'pending_download', 'archived', 'deleted', 'error')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(owner_id) REFERENCES users(id),
                FOREIGN KEY(node_id) REFERENCES nodes(id),
                FOREIGN KEY(volume_id) REFERENCES volumes(id),
                FOREIGN KEY(resource_id) REFERENCES resources(id)
            );
CREATE TABLE group_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER NOT NULL,
                resource_id INTEGER,
                permission_code TEXT NOT NULL,
                allow INTEGER NOT NULL CHECK(allow IN (0,1)),
                created_at TEXT NOT NULL,
                UNIQUE(group_id, resource_id, permission_code),
                FOREIGN KEY(group_id) REFERENCES groups_acl(id) ON DELETE CASCADE,
                FOREIGN KEY(resource_id) REFERENCES resources(id) ON DELETE CASCADE
            );
CREATE TABLE groups_acl (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                code TEXT UNIQUE NOT NULL,
                group_type TEXT NOT NULL,
                parent_id INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY(parent_id) REFERENCES groups_acl(id) ON DELETE SET NULL
            );
CREATE TABLE nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 22,
                connection_type TEXT NOT NULL CHECK(connection_type IN ('agent', 'ssh')),
                agent_url TEXT,
                ssh_username TEXT,
                ssh_password TEXT,
                ssh_key_path TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                last_seen TEXT,
                agent_public_key TEXT,
                agent_token TEXT,
                os_type TEXT,
                disks_json TEXT,
                created_at TEXT NOT NULL
            , storage_priority INTEGER NOT NULL DEFAULT 0, store_all_data INTEGER NOT NULL DEFAULT 0);
CREATE TABLE resource_folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource_id INTEGER NOT NULL,
                folder_path TEXT NOT NULL,
                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(resource_id, folder_path),
                FOREIGN KEY(resource_id) REFERENCES resources(id) ON DELETE CASCADE,
                FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE CASCADE
            );
CREATE TABLE resource_nodes (
                resource_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (resource_id, node_id),
                FOREIGN KEY(resource_id) REFERENCES resources(id) ON DELETE CASCADE,
                FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
            );
CREATE TABLE resource_notes (
    resource_id INTEGER PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
    note TEXT NOT NULL CHECK (length(note) <= 500)
);
CREATE TABLE resources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                code TEXT UNIQUE NOT NULL,
                path TEXT UNIQUE NOT NULL,
                resource_type TEXT NOT NULL,
                size_limit_mb INTEGER NOT NULL DEFAULT 0,
                parent_id INTEGER,
                is_hidden INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY(parent_id) REFERENCES resources(id) ON DELETE SET NULL
            );
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, sha256 TEXT NOT NULL);
CREATE TABLE service_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
CREATE TABLE transfer_blobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER,
                direction TEXT NOT NULL CHECK(direction IN ('to_agent', 'from_agent')),
                node_id INTEGER NOT NULL,
                local_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('ready', 'consumed', 'failed')) DEFAULT 'ready',
                created_at TEXT NOT NULL,
                FOREIGN KEY(file_id) REFERENCES files(id),
                FOREIGN KEY(node_id) REFERENCES nodes(id)
            );
CREATE TABLE user_groups (
                user_id INTEGER NOT NULL,
                group_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (user_id, group_id),
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(group_id) REFERENCES groups_acl(id) ON DELETE CASCADE
            );
CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'employee', 'client')),
                created_at TEXT NOT NULL
            , admin_level TEXT NOT NULL DEFAULT 'none', admin_scope_group_id INTEGER, is_blocked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE volumes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id INTEGER NOT NULL,
                mount_path TEXT NOT NULL,
                label TEXT NOT NULL,
                quota_gb INTEGER NOT NULL,
                quota_bytes INTEGER NOT NULL DEFAULT 0,
                used_gb INTEGER NOT NULL DEFAULT 0,
                used_bytes INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                UNIQUE(node_id, mount_path),
                FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
            );
CREATE UNIQUE INDEX idx_files_share_uuid ON files(share_uuid);
