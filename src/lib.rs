#![allow(clippy::style)]
use worker::*;

mod models;
use models::*;

use core::fmt;

const SIZE_LIMIT: usize = 10 * 1024 * 1024;
const PLAIN_TEXT: http::HeaderValue = http::HeaderValue::from_static("text/plain; charset=utf-8");
const APPLICATION_JSON: http::HeaderValue = http::HeaderValue::from_static("application/json");

#[inline]
fn response(body: String, status: u16) -> Result<http::Response<String>> {
    let mut resp = http::Response::builder().status(status);

    if !body.is_empty() {
        resp = resp.header(http::header::CONTENT_TYPE, PLAIN_TEXT)
                   .header(http::header::CONTENT_LENGTH, body.len());
    }

    resp.body(body).map_err(|error| Error::RustError(error.to_string()))
}

fn json(body: String, status: u16) -> Result<http::Response<String>> {
    http::Response::builder().status(status)
                             .header(http::header::CONTENT_TYPE, APPLICATION_JSON)
                             .header(http::header::CONTENT_LENGTH, body.len())
                             .body(body)
                             .map_err(|error| Error::RustError(error.to_string()))

}

fn bad_request(error: impl fmt::Display) -> Result<http::Response<String>> {
    response(error.to_string(), 404)
}

#[event(fetch)]
pub async fn fetch(req: HttpRequest, env: Env, _ctx: Context) -> Result<http::Response<String>> {
    let name = req.uri().path().trim_matches('/').to_owned();
    if name.is_empty() {
        return bad_request("missing state name");
    }

    let db = env.d1("DB")?;

    match req.method() {
        &http::Method::GET => get_state(&db, &name).await,
        &http::Method::POST => update_state(req, &db, &name).await,
        &http::Method::DELETE => delete_state(&db, &name).await,
        // LOCK / UNLOCK are non-standard methods
        _ => {
            let method_str = req.method().as_str();
            if method_str.eq_ignore_ascii_case("LOCK") {
                lock_state(req, &db, &name).await
            } else if method_str.eq_ignore_ascii_case("UNLOCK") {
                unlock_state(req, &db, &name).await
            } else {
                response("Method Not Allowed".to_owned(), 405)
            }
        }
    }
}

///GET  – return current state (empty body / 200 if no state yet)
async fn get_state(db: &D1Database, name: &str) -> Result<http::Response<String>> {
    let stmt = db.prepare("SELECT state FROM tofu_states WHERE name = ?1");
    let query = stmt.bind(&[name.into()])?;

    match query.first::<StateRow>(None).await? {
        Some(row) => json(row.state, 200),
        // OpenTofu/Terraform treat empty 200 as "no state yet"
        None => response(String::new(), 200)
    }
}

///POST – create / update state
///Optional query param: ID=<lock-id> (sent by client while holding the lock)
async fn update_state(req: HttpRequest, db: &D1Database, name: &str) -> Result<http::Response<String>> {
    let (parts, body) = req.into_parts();
    let body = http_ext::body::Collect::new(body, Vec::new()).with_bytes_limit(SIZE_LIMIT)
                                                             .await
                                                             .map_err(|error| Error::RustError(format!("Error reading request body: {error}")))
                                                             .and_then(|body| String::from_utf8(body).map_err(|_| Error::RustError("Not a valid utf-8 string".to_owned())))?;

    // verify lock ID if present, rejecting request if it doesn't match
    if let Some(query) = parts.uri.query() {
        for (key, value) in query.split('&').filter_map(|kv| kv.split_once('=')) {
            if key.eq_ignore_ascii_case("ID") {
                if let Some(existing) = get_lock(db, name).await? {
                    if existing.id != value {
                        return locked_response(&existing);
                    }
                }
            }
        }
    }

    let stmt = db.prepare(
        "INSERT INTO tofu_states (name, state, updated_at)
         VALUES (?1, ?2, datetime('now'))
         ON CONFLICT(name) DO UPDATE SET
             state = excluded.state,
             updated_at = datetime('now')",
    );
    let query = stmt.bind(&[name.into(), body.into()])?;
    query.run().await?;

    response("OK".to_owned(), 200)
}

///DELETE – purge state
async fn delete_state(db: &D1Database, name: &str) -> Result<http::Response<String>> {
    let stmt = db.prepare("DELETE FROM tofu_states WHERE name = ?1");
    let query = stmt.bind(&[name.into()])?;
    query.run().await?;
    response("OK".to_owned(), 200)
}

///LOCK – acquire lock
///Body = LockInfo JSON
///Success → 200
///Already locked → 423 + current lock info body
async fn lock_state(req: HttpRequest, db: &D1Database, name: &str) -> Result<http::Response<String>> {
    let (_parts, body) = req.into_parts();
    let body = http_ext::body::Collect::new(body, Vec::new()).with_bytes_limit(SIZE_LIMIT)
                                                             .await
                                                             .map_err(|error| Error::RustError(format!("Error reading request body: {error}")))?;
    let new_lock: LockInfo = serde_json::from_slice(&body).map_err(|e| Error::RustError(format!("Invalid lock body: {e}")))?;

    if new_lock.id.is_empty() {
        return bad_request("empty lock::ID");
    }

    // Check existing lock
    if let Some(existing) = get_lock(db, name).await? {
        return locked_response(&existing);
    }

    // Try to acquire (race-safe enough for D1 single-writer semantics)
    let stmt = db.prepare(
        "INSERT INTO tofu_locks (name, lock_info, created_at)
         VALUES (?1, ?2, datetime('now'))",
    );
    let query = stmt.bind(&[name.into(), body.into()])?;

    match query.run().await {
        Ok(_) => response("OK".to_owned(), 200),
        // Concurrent insert – re-read and return conflict
        Err(_) => if let Some(existing) = get_lock(db, name).await? {
            locked_response(&existing)
        } else {
            response("Failed to acquire lock".to_owned(), 500)
        }
    }
}

///UNLOCK – release lock
///Body should contain the LockInfo (at least the ID)
async fn unlock_state(req: HttpRequest, db: &D1Database, name: &str) -> Result<http::Response<String>> {
    let (_parts, body) = req.into_parts();
    let body = http_ext::body::Collect::new(body, Vec::new()).with_bytes_limit(SIZE_LIMIT)
                                                             .await
                                                             .map_err(|error| Error::RustError(format!("Error reading request body: {error}")))?;

    // If body is present, verify the lock ID matches
    if !body.is_empty() {
        if let Ok(incoming) = serde_json::from_slice::<LockInfo>(&body) {
            if let Some(existing) = get_lock(db, name).await? {
                if existing.id != incoming.id {
                    // Wrong lock ID – still return conflict with current holder
                    return locked_response(&existing);
                }
            }
        }
    }

    let stmt = db.prepare("DELETE FROM tofu_locks WHERE name = ?1");
    let query = stmt.bind(&[name.into()])?;
    query.run().await?;

    response("OK".to_owned(), 200)
}

async fn get_lock(db: &D1Database, name: &str) -> Result<Option<LockInfo>> {
    let stmt = db.prepare("SELECT lock_info FROM tofu_locks WHERE name = ?1");
    let query = stmt.bind(&[name.into()])?;

    match query.first::<models::LockRow>(None).await? {
        Some(row) => {
            let info: LockInfo = serde_json::from_str(&row.lock_info).map_err(|error| Error::RustError(format!("Corrupt lock_info: {error}")))?;
            Ok(Some(info))
        }
        None => Ok(None),
    }
}

fn locked_response(lock: &models::LockInfo) -> Result<http::Response<String>> {
    let body = serde_json::to_string(lock).map_err(|error| Error::RustError(error.to_string()))?;
    json(body, 423)
}
