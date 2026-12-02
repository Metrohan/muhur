use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

type Error = StatusCode;
type Db = Arc<Mutex<Connection>>;
type Result<T> = std::result::Result<T, Error>;

fn internal(_: impl std::fmt::Debug) -> Error {
    StatusCode::INTERNAL_SERVER_ERROR
}

fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

fn secret() -> Result<String> {
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(internal)?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}

fn credential(value: &str) -> Result<[u8; 32]> {
    if value.len() != 43
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(hash(value))
}

fn token(headers: &HeaderMap) -> Result<[u8; 32]> {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)
        .and_then(credential)
}

fn device_public_id(token_hash: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"parola-sync/device-id/v1:");
    hasher.update(token_hash);
    let digest = hasher.finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn authorize(db: &Connection, token: &[u8]) -> Result<()> {
    let active: bool = db
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE token=? AND active=1)",
            [token],
            |row| row.get(0),
        )
        .map_err(internal)?;
    if !active {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let ts = now().unwrap_or(0);
    let _ = db.execute(
        "UPDATE devices SET last_seen_at=? WHERE token=?",
        params![ts, token],
    );
    Ok(())
}

fn sequence<T>(db: &Db, action: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    let mut conn = db.lock().map_err(internal)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let result = action(&tx)?;
    tx.commit().map_err(internal)?;
    Ok(result)
}

fn open_db(path: &Path) -> rusqlite::Result<Db> {
    let conn = Connection::open(path)?;
    conn.execute_batch("
        CREATE TABLE IF NOT EXISTS devices (
            token BLOB PRIMARY KEY,
            active INTEGER NOT NULL,
            id TEXT NOT NULL DEFAULT '',
            name TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL DEFAULT 0,
            last_seen_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS pairing (code BLOB PRIMARY KEY, creator BLOB NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS revisions (
            seq INTEGER PRIMARY KEY, revision TEXT NOT NULL UNIQUE, record TEXT NOT NULL, envelope BLOB NOT NULL
        );
    ")?;
    for stmt in [
        "ALTER TABLE devices ADD COLUMN id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE devices ADD COLUMN name TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE devices ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE devices ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0",
    ] {
        let _ = conn.execute(stmt, []);
    }
    // Backfill public IDs for any pre-existing device rows
    let missing: Vec<Vec<u8>> = {
        let mut q = conn.prepare("SELECT token FROM devices WHERE id=''")?;
        let rows = q.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for tok in missing {
        let pub_id = device_public_id(&tok);
        conn.execute("UPDATE devices SET id=? WHERE token=?", params![pub_id, tok])?;
    }
    Ok(Arc::new(Mutex::new(conn)))
}

fn create_device(db: &Connection, name: &str) -> Result<String> {
    let value = secret()?;
    let h = hash(&value);
    let pub_id = device_public_id(&h);
    let ts = now()?;
    let clean_name: String = name.trim().chars().take(64).collect();
    db.execute(
        "INSERT INTO devices (token, active, id, name, created_at, last_seen_at) VALUES (?, 1, ?, ?, ?, ?)",
        params![h, pub_id, clean_name, ts, ts],
    )
    .map_err(internal)?;
    Ok(value)
}

fn now() -> Result<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(internal)?
            .as_secs(),
    )
    .map_err(internal)
}

#[derive(Serialize)]
struct Token {
    token: String,
}

#[derive(Serialize, Deserialize)]
struct Code {
    code: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize)]
struct DeviceInfo {
    id: String,
    name: String,
    active: bool,
    created_at: i64,
    last_seen_at: i64,
    is_current: bool,
}

#[derive(Deserialize)]
struct DeviceIdInput {
    id: String,
}

async fn pair(State(db): State<Db>, headers: HeaderMap) -> Result<Json<Code>> {
    let creator = token(&headers)?;
    let code = secret()?;
    let time = now()?;
    sequence(&db, |conn| {
        authorize(conn, &creator)?;
        conn.execute(
            "DELETE FROM pairing WHERE expires<=? OR creator=?",
            params![time, creator],
        )
        .map_err(internal)?;
        conn.execute(
            "INSERT INTO pairing VALUES (?, ?, ?)",
            params![hash(&code), creator, time + 300],
        )
        .map_err(internal)?;
        Ok(Json(Code { code, name: None }))
    })
}

async fn join(State(db): State<Db>, Json(input): Json<Code>) -> Result<Json<Token>> {
    let code = credential(&input.code)?;
    let dev_name = input.name.unwrap_or_default();
    sequence(&db, |conn| {
        let creator: Vec<u8> = conn
            .query_row(
                "SELECT creator FROM pairing WHERE code=? AND expires>?",
                params![code, now()?],
                |row| row.get(0),
            )
            .optional()
            .map_err(internal)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        authorize(conn, &creator)?;
        conn.execute("DELETE FROM pairing WHERE code=?", [code])
            .map_err(internal)?;
        Ok(Json(Token {
            token: create_device(conn, &dev_name)?,
        }))
    })
}

async fn list_devices(State(db): State<Db>, headers: HeaderMap) -> Result<Json<Vec<DeviceInfo>>> {
    let current = token(&headers)?;
    let current_id = device_public_id(&current);
    sequence(&db, |conn| {
        authorize(conn, &current)?;
        let mut q = conn
            .prepare(
                "SELECT id, name, active, created_at, last_seen_at FROM devices ORDER BY active DESC, last_seen_at DESC",
            )
            .map_err(internal)?;
        let items = q
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let active_int: i64 = row.get(2)?;
                Ok(DeviceInfo {
                    is_current: id == current_id,
                    id,
                    name: row.get(1)?,
                    active: active_int != 0,
                    created_at: row.get(3)?,
                    last_seen_at: row.get(4)?,
                })
            })
            .map_err(internal)?
            .collect::<rusqlite::Result<_>>()
            .map_err(internal)?;
        Ok(Json(items))
    })
}

async fn revoke_device(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(input): Json<DeviceIdInput>,
) -> Result<StatusCode> {
    let caller = token(&headers)?;
    let target_id = input.id.trim().to_lowercase();
    if target_id.len() != 16 || !target_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    sequence(&db, |conn| {
        authorize(conn, &caller)?;
        let target_tok: Option<Vec<u8>> = conn
            .query_row(
                "SELECT token FROM devices WHERE id=?",
                [&target_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(internal)?;
        let Some(tok) = target_tok else {
            return Err(StatusCode::NOT_FOUND);
        };
        conn.execute("UPDATE devices SET active=0 WHERE token=?", [&tok])
            .map_err(internal)?;
        conn.execute("DELETE FROM pairing WHERE creator=?", [&tok])
            .map_err(internal)?;
        Ok(StatusCode::NO_CONTENT)
    })
}

async fn revoke(State(db): State<Db>, headers: HeaderMap) -> Result<StatusCode> {
    let value = token(&headers)?;
    sequence(&db, |conn| {
        authorize(conn, &value)?;
        conn.execute("UPDATE devices SET active=0 WHERE token=?", [value])
            .map_err(internal)?;
        conn.execute("DELETE FROM pairing WHERE creator=?", [value])
            .map_err(internal)?;
        Ok(StatusCode::NO_CONTENT)
    })
}

#[derive(Deserialize, Serialize)]
struct Revision {
    record: String,
    revision: String,
    envelope: String,
}

#[derive(Deserialize)]
struct Pull {
    after: i64,
}

#[derive(Serialize)]
struct Cursor {
    seq: i64,
}

#[derive(Serialize)]
struct Change {
    seq: i64,
    #[serde(flatten)]
    revision: Revision,
}

fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn append(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(input): Json<Revision>,
) -> Result<Json<Cursor>> {
    let value = token(&headers)?;
    if !valid_id(&input.record) || !valid_id(&input.revision) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let encrypted = STANDARD
        .decode(&input.envelope)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if !(28..=65564).contains(&encrypted.len()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    sequence(&db, |conn| {
        authorize(conn, &value)?;
        let existing: Option<(i64, String, Vec<u8>)> = conn
            .query_row(
                "SELECT seq, record, envelope FROM revisions WHERE revision=?",
                [&input.revision],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(internal)?;
        if let Some((seq, record, envelope)) = existing {
            if record != input.record || envelope != encrypted {
                return Err(StatusCode::CONFLICT);
            }
            return Ok(Json(Cursor { seq }));
        }
        conn.execute(
            "INSERT INTO revisions (revision, record, envelope) VALUES (?, ?, ?)",
            params![input.revision, input.record, encrypted],
        )
        .map_err(internal)?;
        Ok(Json(Cursor {
            seq: conn.last_insert_rowid(),
        }))
    })
}

async fn pull(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(input): Json<Pull>,
) -> Result<Json<Vec<Change>>> {
    let value = token(&headers)?;
    if input.after < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    sequence(&db, |conn| {
        authorize(conn, &value)?;
        let mut query = conn.prepare("SELECT seq, record, revision, envelope FROM revisions WHERE seq>? ORDER BY seq LIMIT 16").map_err(internal)?;
        let changes = query
            .query_map([input.after], |row| {
                let encrypted: Vec<u8> = row.get(3)?;
                Ok(Change {
                    seq: row.get(0)?,
                    revision: Revision {
                        record: row.get(1)?,
                        revision: row.get(2)?,
                        envelope: STANDARD.encode(encrypted),
                    },
                })
            })
            .map_err(internal)?
            .collect::<rusqlite::Result<_>>()
            .map_err(internal)?;
        Ok(Json(changes))
    })
}

fn snapshot(source: &Path, target: &Path) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::{fs, os::unix::fs::OpenOptionsExt};

    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let db = Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let temporary = parent.join(format!(
        ".parola-backup-{}",
        secret().map_err(|e| e.to_string())?
    ));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| -> std::result::Result<(), Box<dyn std::error::Error>> {
        db.execute(
            "VACUUM INTO ?",
            [temporary.to_str().ok_or("Backup path must be UTF-8")?],
        )?;
        file.sync_all()?;
        fs::hard_link(&temporary, target)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    let cleanup = fs::remove_file(&temporary);
    result?;
    cleanup?;
    Ok(())
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [command, source, target] = args.as_slice() {
        if command == "backup" {
            return snapshot(Path::new(source), Path::new(target));
        }
    }
    let [command, path] = args.as_slice() else {
        return Err(
            "usage: parola-sync (bootstrap|serve) DATABASE or parola-sync backup DATABASE TARGET"
                .into(),
        );
    };
    match command.to_str() {
        Some("bootstrap") => {
            let db = open_db(Path::new(path))?;
            let value = sequence(&db, |conn| {
                let exists: bool = conn
                    .query_row("SELECT EXISTS (SELECT 1 FROM devices)", [], |row| {
                        row.get(0)
                    })
                    .map_err(internal)?;
                if exists {
                    return Err(StatusCode::CONFLICT);
                }
                create_device(conn, "bootstrap")
            })
            .map_err(|status| status.to_string())?;
            println!("{value}");
        }
        Some("serve") => {
            let db = open_db(Path::new(path))?;
            let app = Router::new()
                .route("/health", get(|| async { StatusCode::NO_CONTENT }))
                .route("/v1/pair", post(pair))
                .route("/v1/join", post(join))
                .route("/v1/revoke-self", post(revoke))
                .route("/v1/devices", get(list_devices))
                .route("/v1/devices/revoke", post(revoke_device))
                .route("/v1/append", post(append))
                .route("/v1/pull", post(pull))
                .layer(DefaultBodyLimit::max(96 * 1024))
                .with_state(db);
            let bind_addr =
                std::env::var("PAROLA_BIND").unwrap_or_else(|_| "127.0.0.1:8732".to_string());
            tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()?
                .block_on(async {
                    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
                    axum::serve(listener, app).await
                })?;
        }
        _ => return Err(
            "usage: parola-sync (bootstrap|serve) DATABASE or parola-sync backup DATABASE TARGET"
                .into(),
        ),
    }
    Ok(())
}
