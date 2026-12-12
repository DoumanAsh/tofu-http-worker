#![allow(clippy::style)]
use worker::*;

mod utils;
use utils::UserAgent;
mod models;
use models::*;

use core::fmt;

const SIZE_LIMIT: usize = 10 * 1024 * 1024;
const PLAIN_TEXT: http::HeaderValue = http::HeaderValue::from_static("text/plain; charset=utf-8");
const APPLICATION_JSON: http::HeaderValue = http::HeaderValue::from_static("application/json");
const REQUEST_ID: http::HeaderName = http::HeaderName::from_static("x-request-id");

const REQ_LOCK_ID: &str = "req.lock_id";
const DB_LOCK_ID: &str = "db.lock_id";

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

fn request_too_large(limit: usize) -> Result<http::Response<String>> {
    response(format!("Request body cannot be greater than {limit} bytes"), 413)
}

async fn read_body(body: worker::Body, limit: usize) -> Result<Vec<u8>, Result<http::Response<String>>> {
    use http_ext::body::CollectError;
    let result = http_ext::body::Collect::new(body, Vec::new()).with_bytes_limit(SIZE_LIMIT).await;

    match result {
        Ok(body) => Ok(body),
        Err(CollectError::Overflow) => Err(request_too_large(limit)),
        Err(error) => Err(Err(Error::RustError(error.to_string())))
    }
}

#[event(fetch)]
pub async fn fetch(req: HttpRequest, env: Env, _ctx: Context) -> Result<http::Response<String>> {
    observability::enter_span_async("tofu-http-request", |span| async move {
        span.set_status(observability::SpanStatus::Ok);

        let user_agent = match req.headers().get(http::header::USER_AGENT).and_then(|value| value.to_str().ok()).and_then(UserAgent::parse_header) {
            Some(agent) => agent,
            None => return response(String::new(), 404),
        };

        span.set_attribute("http.route", "/:name");
        span.set_attribute("http.request.method", req.method().as_str());
        if let Some(request_id) = req.headers().get(REQUEST_ID).and_then(|value| value.to_str().ok()) {
            span.set_attribute("http.request_id", request_id);
        }
        if let Some(scheme) = req.uri().scheme_str() {
            span.set_attribute("url.scheme", scheme);
        }
        span.set_attribute("url.path", req.uri().path());
        if let Some(query) = req.uri().query() {
            span.set_attribute("url.query", query);
        }
        span.set_attribute("user_agent.name", user_agent.name);
        span.set_attribute("user_agent.version", user_agent.version);

        let name = req.uri().path().trim_matches('/').to_owned();
        if name.is_empty() {
            return bad_request("missing state name");
        }

        span.set_attribute("state.name", name.as_str());

        let db = env.d1("DB")?;
        //Verify user account has token associated with it
        //otherwise we reject all requests since I don't want randoms to use my http backend, duh
        if let Some(auth) = req.headers().get(http::header::AUTHORIZATION).and_then(|value| value.to_str().ok()) {
            let secret_salt = zeroize::Zeroizing::new(env.secret("SECRET_SALT")?.to_string());

            if let Some((user, hmac)) = utils::generate_hmac(auth, secret_salt) {
                span.set_attribute("user.id", user.as_str());

                let stmt = db.prepare("SELECT COUNT(*) as count FROM tofu_tokens WHERE name = ?1 AND token = ?2");
                let query = stmt.bind(&[user.into(), hmac.into()])?;
                match query.first::<u64>(Some("count")).await? {
                    Some(count) if count > 0 => {
                        span.set_attribute("user.authorization", true);
                    },
                    _ => {
                        span.set_attribute("user.authorization", false);
                        return response(String::new(), 401)
                    }
                }
            } else {
                span.set_attribute("http.authorization", "<invalid>");
                return response(String::new(), 401);
            }
        } else {
            span.set_attribute("http.authorization", "<missing>");
            return response(String::new(), 401);
        }

        let result = match req.method() {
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
        };

        match result {
            Ok(resp) => {
                span.set_attribute("http.response.status_code&", resp.status().as_u16());
                Ok(resp)
            },
            Err(error) => {
                span.record_exception(&error);
                Err(error)
            }
        }
    }).await
}

///GET – return current state (empty body / 200 if no state yet)
fn get_state(db: &D1Database, name: &str) -> impl Future<Output = Result<http::Response<String>>> {
    observability::enter_span_async("tofu-get-state", move |span| async move {
        let stmt = db.prepare("SELECT state FROM tofu_states WHERE name = ?1");
        let query = stmt.bind(&[name.into()])?;

        match query.first::<StateRow>(None).await? {
            Some(row) => {
                span.set_attribute("state.size", row.state.len());
                json(row.state, 200)
            },
            // OpenTofu/Terraform treat empty 200 as "no state yet"
            None => {
                span.set_attribute("state.size", 0);
                response(String::new(), 200)
            }
        }
    })
}

///POST – create / update state
///Optional query param: ID=<lock-id> (sent by client while holding the lock)
fn update_state(req: HttpRequest, db: &D1Database, name: &str) -> impl Future<Output = Result<http::Response<String>>> {
    observability::enter_span_async("tofu-update-state", move |span| async move {
        let (parts, body) = req.into_parts();

        // Verify lock ID if present, rejecting request if it doesn't match
        // Consider lock to be hard requirement rather than advisory in future
        if let Some(query) = parts.uri.query() {
            for (key, value) in query.split('&').filter_map(|kv| kv.split_once('=')) {
                if key.eq_ignore_ascii_case("ID") {
                    span.set_attribute(REQ_LOCK_ID, value);
                    if let Some(existing) = get_lock(db, name).await? {
                        match existing.lock_info() {
                            Ok(existing) => {
                                span.set_attribute(DB_LOCK_ID, value);
                                if existing.id != value {
                                    return locked_response(&existing);
                                }
                            }
                            Err(error) => return response(format!("LockInfo corrupted: {error}"), 500)
                        };
                    }
                }
            }
        }

        let body = match read_body(body, SIZE_LIMIT).await {
            Ok(body) => match String::from_utf8(body) {
                Ok(body) => body,
                Err(_) => return bad_request("Request body is not valid utf-8 string"),
            },
            Err(result) => return result,
        };

        span.set_attribute("state.size", body.len());

        let stmt = db.prepare("
            INSERT INTO tofu_states (name, state, updated_at) VALUES (?1, ?2, datetime('now'))
            ON CONFLICT(name) DO UPDATE SET state = excluded.state, updated_at = datetime('now')
        ");
        let query = stmt.bind(&[name.into(), body.into()])?;
        query.run().await?;

        response("OK".to_owned(), 200)
    })
}

///DELETE – purge state
fn delete_state(db: &D1Database, name: &str) -> impl Future<Output = Result<http::Response<String>>> {
    observability::enter_span_async("tofu-delete-state", |_span| async {
        let stmt = db.prepare("DELETE FROM tofu_states WHERE name = ?1");
        let query = stmt.bind(&[name.into()])?;
        query.run().await?;
        response("OK".to_owned(), 200)
    })
}

///LOCK – acquire lock
///Body = LockInfo JSON
///Success → 200
///Already locked → 423 + current lock info body
fn lock_state(req: HttpRequest, db: &D1Database, name: &str) -> impl Future<Output = Result<http::Response<String>>> {
    observability::enter_span_async("tofu-lock-state", move |span| async move {
        let (_parts, body) = req.into_parts();
        let body = match read_body(body, SIZE_LIMIT).await {
            Ok(body) => body,
            Err(result) => return result,
        };

        let new_lock: LockInfo = serde_json::from_slice(&body).map_err(|e| Error::RustError(format!("Invalid lock body: {e}")))?;

        span.set_attribute(REQ_LOCK_ID, new_lock.id);
        if new_lock.id.is_empty() {
            return bad_request("empty lock::ID");
        }

        // Check existing lock
        if let Some(existing) = get_lock(db, name).await? {
            return match existing.lock_info() {
                Ok(existing) => {
                    span.set_attribute(DB_LOCK_ID, existing.id);
                    locked_response(&existing)
                },
                Err(error) => response(format!("LockInfo corrupted: {error}"), 500)
            };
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
                match existing.lock_info() {
                    Ok(existing) => {
                        span.set_attribute(DB_LOCK_ID, existing.id);
                        locked_response(&existing)
                    }
                    Err(error) => response(format!("LockInfo corrupted: {error}"), 500)
                }
            } else {
                response("Failed to acquire lock".to_owned(), 500)
            }
        }
    })
}

///UNLOCK – release lock
///Body should contain the LockInfo (at least the ID)
fn unlock_state(req: HttpRequest, db: &D1Database, name: &str) -> impl Future<Output = Result<http::Response<String>>> {
    observability::enter_span_async("tofu-unlock-state", move |span| async move {
        let (_parts, body) = req.into_parts();
        let body = match read_body(body, SIZE_LIMIT).await {
            Ok(body) => body,
            Err(result) => return result,
        };

        // If body is present, verify the lock ID matches
        if !body.is_empty() {
            match serde_json::from_slice::<LockInfo>(&body) {
                Ok(incoming) => {
                    span.set_attribute(REQ_LOCK_ID, incoming.id);
                    if let Some(existing) = get_lock(db, name).await? {
                        match existing.lock_info() {
                            Ok(existing) => {
                                span.set_attribute(DB_LOCK_ID, existing.id);
                                if existing.id != incoming.id {
                                    // Wrong lock ID – still return conflict with current holder
                                    return locked_response(&existing);
                                }
                            },
                            Err(error) => return response(format!("LockInfo corrupted: {error}"), 500),
                        }
                    }
                }
                Err(error) => return bad_request(format!("Invalid request: {error}")),
            }
        }

        let stmt = db.prepare("DELETE FROM tofu_locks WHERE name = ?1");
        let query = stmt.bind(&[name.into()])?;
        query.run().await?;

        response("OK".to_owned(), 200)
    })
}

fn get_lock(db: &D1Database, name: &str) -> impl Future<Output = Result<Option<LockRow>>> {
    observability::enter_span_async("tofu-get-lock", |_span| async {
        let stmt = db.prepare("SELECT lock_info FROM tofu_locks WHERE name = ?1");
        let query = stmt.bind(&[name.into()])?;

        match query.first::<models::LockRow>(None).await? {
            Some(row) => Ok(Some(row)),
            None => Ok(None),
        }
    })
}

fn locked_response(lock: &models::LockInfo) -> Result<http::Response<String>> {
    let body = serde_json::to_string(lock).map_err(|error| Error::RustError(error.to_string()))?;
    json(body, 423)
}
