//! SQLite storage via rusqlite. Phase 1 tables (sessions, tasks,
//! usage_records) + Phase 2 migration 0002 (tool_executions, approvals,
//! audit_events, evidence). No transcript content is ever stored.

use rusqlite::{Connection, params};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const CURRENT_SCHEMA_VERSION: i64 = 2;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error(
        "database at {path} appears corrupt or unreadable ({detail}); it was left untouched. \
         Move it aside manually if you want RustySec to start a fresh database"
    )]
    Corrupt { path: PathBuf, detail: String },
    #[error(
        "database schema version {found} is newer than this binary supports ({supported}); upgrade RustySec"
    )]
    NewerDb { found: i64, supported: i64 },
}

#[derive(Debug, Clone)]
pub struct UsageRow {
    pub id: String,
    pub session_id: String,
    pub task_id: String,
    pub provider: String,
    pub model: String,
    pub tier: String,
    pub phase: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
    pub estimated: bool,
    pub api_calls: u64,
    pub latency_ms: Option<u64>,
    pub routing_reason: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct Totals {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
    pub estimated_records: u64,
    pub records: u64,
}

#[derive(Debug, Clone)]
pub struct ToolExecutionRow {
    pub id: String,
    pub session_id: String,
    pub task_id: String,
    pub agent_id: String,
    pub tool: String,
    pub risk_class: String,
    pub args_redacted_json: String,
    pub target: Option<String>,
    pub scope_verdict: String,
    pub scope_hash: Option<String>,
    pub approval_id: Option<String>,
    pub status: String,
    pub error_code: Option<String>,
    pub duration_ms: u64,
    pub exit_status: Option<i64>,
    pub evidence_id: Option<String>,
    pub cached: bool,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ApprovalRow {
    pub id: String,
    pub session_id: String,
    pub task_id: Option<String>,
    pub tool: String,
    pub target: Option<String>,
    pub risk_class: String,
    pub decision: String,
    pub scope_hash: Option<String>,
    pub decided_at: String,
}

#[derive(Debug, Clone)]
pub struct AuditEventRow {
    pub id: String,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub event_type: String,
    pub detail_redacted_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceRow {
    pub id: String,
    pub session_id: String,
    pub tool_execution_id: Option<String>,
    pub kind: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub contains_secret_patterns: bool,
    pub created_at: String,
}

pub struct Store {
    conn: Connection,
    pub path: PathBuf,
}

fn ensure_dir_0700(dir: &Path) -> Result<(), StorageError> {
    std::fs::create_dir_all(dir).map_err(|e| StorageError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn set_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

impl Store {
    /// Open (creating/migrating lazily) the database at `path`.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_dir_0700(parent)?;
            }
        }
        let existed_nonempty = std::fs::metadata(path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        let mut conn = Connection::open(path).map_err(|e| StorageError::Corrupt {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        // Detect corrupt/non-SQLite files before writing anything.
        let quick: Result<String, _> = conn.query_row("PRAGMA quick_check", [], |r| r.get(0));
        match quick {
            Ok(ref s) if s == "ok" => {}
            Ok(other) => {
                return Err(StorageError::Corrupt {
                    path: path.to_path_buf(),
                    detail: other,
                });
            }
            Err(e) => {
                return Err(StorageError::Corrupt {
                    path: path.to_path_buf(),
                    detail: e.to_string(),
                });
            }
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = DELETE;",
        )?;
        let version = current_version(&conn)?;
        if version > CURRENT_SCHEMA_VERSION {
            return Err(StorageError::NewerDb {
                found: version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        if version < CURRENT_SCHEMA_VERSION {
            if existed_nonempty && version > 0 {
                // Backup before migrating an existing database (plan §8.2).
                let backup = path.with_extension(format!("db.bak-{version}"));
                std::fs::copy(path, &backup).map_err(|e| StorageError::Io {
                    path: backup.clone(),
                    source: e,
                })?;
                set_0600(&backup);
            }
            migrate(&mut conn, version)?;
        }
        set_0600(path);
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn create_session(&self, id: &str, mode: &str, autonomy: &str) -> Result<(), StorageError> {
        let now = rustysec_core::now_rfc3339();
        self.conn.execute(
            "INSERT INTO sessions(id, created_at, updated_at, mode, autonomy, status)
             VALUES (?1, ?2, ?2, ?3, ?4, 'active')",
            params![id, now, mode, autonomy],
        )?;
        Ok(())
    }

    pub fn finish_session(&self, id: &str, status: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE sessions SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status, rustysec_core::now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn create_task(&self, id: &str, session_id: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO tasks(id, session_id, created_at, status) VALUES (?1, ?2, ?3, 'active')",
            params![id, session_id, rustysec_core::now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn finish_task(
        &self,
        id: &str,
        status: &str,
        termination_reason: Option<&str>,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE tasks SET status = ?2, termination_reason = ?3 WHERE id = ?1",
            params![id, status, termination_reason],
        )?;
        Ok(())
    }

    pub fn insert_usage(&self, r: &UsageRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO usage_records(
                id, session_id, task_id, provider, model, tier, phase,
                input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                estimated, api_calls, latency_ms, routing_reason, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                r.id,
                r.session_id,
                r.task_id,
                r.provider,
                r.model,
                r.tier,
                r.phase,
                r.input_tokens as i64,
                r.output_tokens as i64,
                r.cached_tokens as i64,
                r.estimated_cost_usd,
                r.estimated as i64,
                r.api_calls as i64,
                r.latency_ms.map(|v| v as i64),
                r.routing_reason,
                r.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn usage_rows(&self, session_id: Option<&str>) -> Result<Vec<UsageRow>, StorageError> {
        let sql_all = "SELECT id, session_id, task_id, provider, model, tier, phase,
                              input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                              estimated, api_calls, latency_ms, routing_reason, created_at
                       FROM usage_records ORDER BY created_at, id";
        let sql_session = "SELECT id, session_id, task_id, provider, model, tier, phase,
                              input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                              estimated, api_calls, latency_ms, routing_reason, created_at
                       FROM usage_records WHERE session_id = ?1 ORDER BY created_at, id";
        let mut stmt = self.conn.prepare(if session_id.is_some() {
            sql_session
        } else {
            sql_all
        })?;
        let map = |row: &rusqlite::Row<'_>| -> rusqlite::Result<UsageRow> {
            Ok(UsageRow {
                id: row.get(0)?,
                session_id: row.get(1)?,
                task_id: row.get(2)?,
                provider: row.get(3)?,
                model: row.get(4)?,
                tier: row.get(5)?,
                phase: row.get(6)?,
                input_tokens: row.get::<_, i64>(7)? as u64,
                output_tokens: row.get::<_, i64>(8)? as u64,
                cached_tokens: row.get::<_, i64>(9)? as u64,
                estimated_cost_usd: row.get(10)?,
                estimated: row.get::<_, i64>(11)? != 0,
                api_calls: row.get::<_, i64>(12)? as u64,
                latency_ms: row.get::<_, Option<i64>>(13)?.map(|v| v as u64),
                routing_reason: row.get(14)?,
                created_at: row.get(15)?,
            })
        };
        let rows = match session_id {
            Some(sid) => stmt.query_map(params![sid], map)?,
            None => stmt.query_map([], map)?,
        };
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn set_session_scope_hash(&self, id: &str, hash: Option<&str>) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE sessions SET scope_hash = ?2 WHERE id = ?1",
            params![id, hash],
        )?;
        Ok(())
    }

    pub fn insert_approval(&self, r: &ApprovalRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO approvals(id, session_id, task_id, tool, target, risk_class, decision, scope_hash, decided_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![r.id, r.session_id, r.task_id, r.tool, r.target, r.risk_class, r.decision, r.scope_hash, r.decided_at],
        )?;
        Ok(())
    }

    pub fn insert_tool_execution(&self, r: &ToolExecutionRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO tool_executions(id, session_id, task_id, agent_id, tool, risk_class,
                args_redacted_json, target, scope_verdict, scope_hash, approval_id, status,
                error_code, duration_ms, exit_status, evidence_id, cached, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                r.id,
                r.session_id,
                r.task_id,
                r.agent_id,
                r.tool,
                r.risk_class,
                r.args_redacted_json,
                r.target,
                r.scope_verdict,
                r.scope_hash,
                r.approval_id,
                r.status,
                r.error_code,
                r.duration_ms as i64,
                r.exit_status,
                r.evidence_id,
                r.cached as i64,
                r.created_at
            ],
        )?;
        Ok(())
    }

    pub fn insert_audit_event(&self, r: &AuditEventRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO audit_events(id, session_id, task_id, event_type, detail_redacted_json, created_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![r.id, r.session_id, r.task_id, r.event_type, r.detail_redacted_json, r.created_at],
        )?;
        Ok(())
    }

    pub fn insert_evidence(&self, r: &EvidenceRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO evidence(id, session_id, tool_execution_id, kind, path, sha256,
                size_bytes, truncated, contains_secret_patterns, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                r.id,
                r.session_id,
                r.tool_execution_id,
                r.kind,
                r.path,
                r.sha256,
                r.size_bytes as i64,
                r.truncated as i64,
                r.contains_secret_patterns as i64,
                r.created_at
            ],
        )?;
        Ok(())
    }

    /// Data directory (parent of the DB file); evidence lives under it.
    pub fn data_dir(&self) -> PathBuf {
        self.path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Write raw evidence bytes to evidence/<session>/<id>.txt (0700/0600)
    /// and record metadata. Returns the evidence row. Caller supplies the
    /// SHA-256 hex (computed by the tools crate) to keep storage hash-free.
    // Evidence metadata fields are all required; a params struct would
    // only move the same list around for two call sites.
    #[allow(clippy::too_many_arguments)]
    pub fn write_evidence(
        &self,
        session_id: &str,
        tool_execution_id: Option<&str>,
        evidence_id: &str,
        bytes: &[u8],
        sha256_hex: &str,
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<EvidenceRow, StorageError> {
        let rel = format!("evidence/{session_id}/{evidence_id}.txt");
        let abs = self.data_dir().join(&rel);
        if let Some(parent) = abs.parent() {
            ensure_dir_0700(parent)?;
            if let Some(grand) = parent.parent() {
                ensure_dir_0700(grand)?;
            }
        }
        std::fs::write(&abs, bytes).map_err(|e| StorageError::Io {
            path: abs.clone(),
            source: e,
        })?;
        set_0600(&abs);
        let row = EvidenceRow {
            id: evidence_id.to_string(),
            session_id: session_id.to_string(),
            tool_execution_id: tool_execution_id.map(|s| s.to_string()),
            kind: "tool-output".to_string(),
            path: rel,
            sha256: sha256_hex.to_string(),
            size_bytes: bytes.len() as u64,
            truncated,
            contains_secret_patterns,
            created_at: rustysec_core::now_rfc3339(),
        };
        self.insert_evidence(&row)?;
        Ok(row)
    }

    pub fn tool_execution_count(&self, session_id: &str) -> Result<u64, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM tool_executions WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    pub fn approval_count(&self, session_id: &str) -> Result<u64, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM approvals WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    pub fn audit_event_types(&self, session_id: &str) -> Result<Vec<String>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT event_type FROM audit_events WHERE session_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![session_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn session_totals(&self, session_id: &str) -> Result<Totals, StorageError> {
        let rows = self.usage_rows(Some(session_id))?;
        Ok(totals_of(&rows))
    }
}

pub fn totals_of(rows: &[UsageRow]) -> Totals {
    let mut t = Totals::default();
    for r in rows {
        t.records += 1;
        t.calls += r.api_calls;
        t.input_tokens += r.input_tokens;
        t.output_tokens += r.output_tokens;
        t.cached_tokens += r.cached_tokens;
        t.estimated_cost_usd += r.estimated_cost_usd;
        if r.estimated {
            t.estimated_records += 1;
        }
    }
    t
}

fn current_version(conn: &Connection) -> Result<i64, StorageError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
        [],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    let v: Option<i64> = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
        r.get(0)
    })?;
    Ok(v.unwrap_or(0))
}

fn migrate(conn: &mut Connection, from: i64) -> Result<(), StorageError> {
    if from < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations(
                 version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             CREATE TABLE sessions(
                 id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                 mode TEXT NOT NULL, autonomy TEXT NOT NULL, status TEXT NOT NULL);
             CREATE TABLE tasks(
                 id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id),
                 created_at TEXT NOT NULL, status TEXT NOT NULL, termination_reason TEXT);
             CREATE TABLE usage_records(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 task_id TEXT NOT NULL REFERENCES tasks(id),
                 provider TEXT NOT NULL, model TEXT NOT NULL, tier TEXT NOT NULL,
                 phase TEXT NOT NULL,
                 input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
                 cached_tokens INTEGER NOT NULL, estimated_cost_usd REAL NOT NULL,
                 estimated INTEGER NOT NULL, api_calls INTEGER NOT NULL,
                 latency_ms INTEGER, routing_reason TEXT, created_at TEXT NOT NULL);
             CREATE INDEX idx_usage_session ON usage_records(session_id);
             CREATE INDEX idx_usage_created ON usage_records(created_at);
             CREATE INDEX idx_usage_model ON usage_records(model);",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        tx.commit()?;
    }

    if from < 2 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE approvals(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 task_id TEXT REFERENCES tasks(id),
                 tool TEXT NOT NULL, target TEXT, risk_class TEXT NOT NULL,
                 decision TEXT NOT NULL, scope_hash TEXT, decided_at TEXT NOT NULL);
             CREATE TABLE evidence(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 tool_execution_id TEXT,
                 kind TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL, truncated INTEGER NOT NULL DEFAULT 0,
                 contains_secret_patterns INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL);
             CREATE TABLE tool_executions(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 task_id TEXT NOT NULL REFERENCES tasks(id),
                 agent_id TEXT NOT NULL DEFAULT 'main',
                 tool TEXT NOT NULL, risk_class TEXT NOT NULL,
                 args_redacted_json TEXT NOT NULL, target TEXT,
                 scope_verdict TEXT NOT NULL, scope_hash TEXT,
                 approval_id TEXT REFERENCES approvals(id),
                 status TEXT NOT NULL, error_code TEXT,
                 duration_ms INTEGER NOT NULL, exit_status INTEGER,
                 evidence_id TEXT REFERENCES evidence(id),
                 cached INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
             CREATE INDEX idx_exec_session ON tool_executions(session_id);
             CREATE INDEX idx_exec_task ON tool_executions(task_id);
             CREATE TABLE audit_events(
                 id TEXT PRIMARY KEY,
                 session_id TEXT REFERENCES sessions(id),
                 task_id TEXT REFERENCES tasks(id),
                 event_type TEXT NOT NULL, detail_redacted_json TEXT NOT NULL,
                 created_at TEXT NOT NULL);
             CREATE INDEX idx_audit_session ON audit_events(session_id);
             ALTER TABLE tasks ADD COLUMN agent_id TEXT NOT NULL DEFAULT 'main';
             ALTER TABLE sessions ADD COLUMN scope_hash TEXT;",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (2, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(session: &str, task: &str) -> UsageRow {
        UsageRow {
            id: rustysec_core::new_id("usage"),
            session_id: session.into(),
            task_id: task.into(),
            provider: "openai-compatible".into(),
            model: "m".into(),
            tier: "standard".into(),
            phase: "analysis".into(),
            input_tokens: 1834,
            output_tokens: 412,
            cached_tokens: 1200,
            estimated_cost_usd: 0.001578,
            estimated: false,
            api_calls: 1,
            latency_ms: Some(10),
            routing_reason: Some("default-tier".into()),
            created_at: rustysec_core::now_rfc3339(),
        }
    }

    #[test]
    fn migration_insert_query_and_idempotent_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/rustysec.db");
        {
            let store = Store::open(&path).unwrap();
            store.create_session("sess_A", "learn", "assisted").unwrap();
            store.create_task("task_A", "sess_A").unwrap();
            store.insert_usage(&row("sess_A", "task_A")).unwrap();
            let totals = store.session_totals("sess_A").unwrap();
            assert_eq!(totals.input_tokens, 1834);
            assert_eq!(totals.cached_tokens, 1200);
            assert_eq!(totals.records, 1);
        }
        // Reopen: migration is a no-op, data intact.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.usage_rows(None).unwrap().len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dmode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700);
        }
    }

    #[test]
    fn no_transcript_columns_exist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        let store = Store::open(&path).unwrap();
        let mut stmt = store
            .conn
            .prepare("SELECT name FROM pragma_table_info('usage_records')")
            .unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        for banned in ["prompt", "response", "content", "transcript", "message"] {
            assert!(!cols.iter().any(|c| c.contains(banned)), "{cols:?}");
        }
    }

    #[test]
    fn corrupt_db_is_typed_error_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        std::fs::write(&path, b"this is not sqlite at all, really").unwrap();
        let before = std::fs::read(&path).unwrap();
        match Store::open(&path) {
            Err(StorageError::Corrupt { .. }) => {}
            Err(e) => panic!("wrong error: {e}"),
            Ok(_) => panic!("corrupt db opened"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn migration_0001_to_0002_upgrades_phase1_db_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        // Build a Phase 1 (schema v1) fixture DB by hand.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
                 INSERT INTO schema_migrations VALUES (1, '2026-12-10T00:00:00Z');
                 CREATE TABLE sessions(id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, mode TEXT NOT NULL, autonomy TEXT NOT NULL, status TEXT NOT NULL);
                 CREATE TABLE tasks(id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id), created_at TEXT NOT NULL, status TEXT NOT NULL, termination_reason TEXT);
                 CREATE TABLE usage_records(id TEXT PRIMARY KEY, session_id TEXT NOT NULL, task_id TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, tier TEXT NOT NULL, phase TEXT NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, cached_tokens INTEGER NOT NULL, estimated_cost_usd REAL NOT NULL, estimated INTEGER NOT NULL, api_calls INTEGER NOT NULL, latency_ms INTEGER, routing_reason TEXT, created_at TEXT NOT NULL);
                 INSERT INTO sessions VALUES ('sess_P1','2026-12-10T00:00:00Z','2026-12-10T00:00:00Z','learn','assisted','closed');
                 INSERT INTO tasks VALUES ('task_P1','sess_P1','2026-12-10T00:00:00Z','completed',NULL);
                 INSERT INTO usage_records VALUES ('usage_P1','sess_P1','task_P1','openai-compatible','m','standard','analysis',88,71,0,0.000028,0,1,10,NULL,'2026-12-10T00:00:00Z');",
            ).unwrap();
        }
        let store = Store::open(&path).unwrap();
        // Phase 1 data intact, backup created, v2 tables usable.
        assert_eq!(store.usage_rows(None).unwrap().len(), 1);
        assert!(
            path.with_extension("db.bak-1").exists(),
            "pre-migration backup"
        );
        assert_eq!(current_version(&store.conn).unwrap(), 2);
        store
            .create_session("sess_P2", "audit", "assisted")
            .unwrap();
        store.create_task("task_P2", "sess_P2").unwrap();
        let ev = store
            .write_evidence(
                "sess_P2",
                None,
                "ev_TEST123",
                b"raw output",
                "abc123",
                false,
                true,
            )
            .unwrap();
        assert_eq!(ev.size_bytes, 10);
        let abs = store.data_dir().join(&ev.path);
        assert_eq!(std::fs::read(&abs).unwrap(), b"raw output");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&abs).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(abs.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        store
            .insert_approval(&ApprovalRow {
                id: "appr_T".into(),
                session_id: "sess_P2".into(),
                task_id: Some("task_P2".into()),
                tool: "fs_list".into(),
                target: Some(".".into()),
                risk_class: "read-only".into(),
                decision: "auto".into(),
                scope_hash: None,
                decided_at: rustysec_core::now_rfc3339(),
            })
            .unwrap();
        assert_eq!(store.approval_count("sess_P2").unwrap(), 1);
        // Reopen idempotent.
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(current_version(&store.conn).unwrap(), 2);
    }

    #[test]
    fn newer_db_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        {
            let store = Store::open(&path).unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES (99, 'x')",
                    [],
                )
                .unwrap();
        }
        match Store::open(&path) {
            Err(StorageError::NewerDb { found: 99, .. }) => {}
            Err(e) => panic!("wrong error: {e}"),
            Ok(_) => panic!("newer db opened"),
        }
    }
}
