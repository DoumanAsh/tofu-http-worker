export interface Env {
    ///DB binding
    DB: D1Database;
    ///Secret used to HMAC incoming tokens
    SECRET_SALT: string;
}

interface LockInfo {
    ID: string;
    Operation?: string;
    Info?: string;
    Who?: string;
    Version?: string;
    Created?: string;
    Path?: string;
}

const encoder = new TextEncoder();
const REQ_LOCK_ID = "req.lock_id";
const DB_LOCK_ID = "db.lock_id";

export default {
    ///Entry point
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        try {
            const url = new URL(request.url);
            // Expect /:name  (first path segment = state name)
            const name = url.pathname.replace(/^\/+|\/+$/g, "");
            if (name.length === 0) {
                return jsonError(400, "Missing state name");
            }
            const currentSpan = ctx.tracing.getActiveSpan();
            if (currentSpan) {
                currentSpan.setAttribute("tofu.state.name", name);

                const request_id = request.headers.get("x-request-id");
                if (!request_id) {
                    currentSpan.setAttribute("http.request_id", name);
                }
            }

            // Auth before any state/lock work
            const authed = await authorize(request, env);
            if (!authed) {
                return jsonError(401, "Unauthorized");
            }

            const method = request.method.toUpperCase();

            switch (method) {
                case "GET":
                    return getState(env.DB, name, ctx);
                case "POST":
                    return updateState(request, env.DB, name, url, ctx);
                case "DELETE":
                    return deleteState(env.DB, name, ctx);
                case "LOCK":
                    return lockState(request, env.DB, name, ctx);
                case "UNLOCK":
                    return unlockState(request, env.DB, name, ctx);
                default:
                    return jsonError(405, "Method Not Allowed");
            }
        } catch (err) {
            const message = err instanceof Error ? err.message : "Internal error";
            return jsonError(500, message);
        }
    },
};

function extractBasicAuth(request: Request): { username: string; token: string } | null {
    const auth = request.headers.get("Authorization");
    if (!auth) return null;

    const [scheme, encoded] = auth.split(/\s+/, 2);
    if (!scheme || !encoded || scheme.toLowerCase() !== "basic") {
        return null;
    }

    let decoded: string;
    try {
        decoded = atob(encoded);
    } catch {
        return null;
    }

    // Split on first ":" only — token may contain ":"
    const colon = decoded.indexOf(":");
    if (colon <= 0) return null;

    const username = decoded.slice(0, colon);
    const token = decoded.slice(colon + 1);
    if (!username || !token) return null;

    return { username, token };
}

///Verify request is authorized with basic auth
async function authorize(request: Request, env: Env): Promise<boolean> {
    const parsed = extractBasicAuth(request);
    if (!parsed) return false;

    const { username, token } = parsed;

    const hash = await hmacSha256(token, env.SECRET_SALT);

    const row = await env.DB.prepare("SELECT 1 AS ok FROM tofu_tokens WHERE name = ?1 AND hash = ?2 LIMIT 1").bind(username, hash).first<{ ok: number }>();

    return row?.ok === 1;
}

async function hmacSha256(token: string, secret: string): Promise<ArrayBuffer> {
    const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return crypto.subtle.sign("HMAC", key, encoder.encode(token));
}

///GET – current state (empty 200 if none)
async function getState(db: D1Database, name: string, ctx: ExecutionContext): Promise<Response> {
    return ctx.tracing.startActiveSpan("tofu-get-state", async (span) => {
        const row = await db.prepare("SELECT state FROM tofu_states WHERE name = ?1").bind(name).first<{ state: string }>();

        if (!row) {
            span.setAttribute("tofu.state.size", 0);
            return new Response(null, { status: 200 });
        }

        span.setAttribute("tofu.state.size", row.state.length);
        return new Response(row.state, {
            status: 200,
            headers: { "Content-Type": "application/json" },
        });
    });
}

///POST – create/update state.
//
//If a lock exists, require matching ?ID=
async function updateState(request: Request, db: D1Database, name: string, url: URL, ctx: ExecutionContext): Promise<Response> {
    return ctx.tracing.startActiveSpan("tofu-update-state", async (span) => {
        const body = await request.text();
        const incomingId = url.searchParams.get("ID");

        const existing = await getLock(db, name);
        if (existing) {
            span.setAttribute(DB_LOCK_ID, existing.ID);
            if (incomingId !== null && incomingId !== existing.ID) {
                span.setAttribute(REQ_LOCK_ID, incomingId);
                return lockedResponse(existing);
            }
        }

        await db.prepare("INSERT INTO tofu_states (name, state, updated_at) VALUES (?1, ?2, datetime('now')) ON CONFLICT(name) DO UPDATE SET state = excluded.state, updated_at = datetime('now')").bind(name, body).run();

        return new Response("OK", { status: 200 });
    });
}

///DELETE – purge state
async function deleteState(db: D1Database, name: string, ctx: ExecutionContext): Promise<Response> {
    return ctx.tracing.startActiveSpan("tofu-delete-state", async (_span) => {
        await db.prepare("DELETE FROM tofu_states WHERE name = ?1").bind(name).run();
        return new Response("OK", { status: 200 });
    });
}

///LOCK
async function lockState(request: Request, db: D1Database, name: string, ctx: ExecutionContext): Promise<Response> {
    return ctx.tracing.startActiveSpan("tofu-delete-state", async (span) => {
        const body = await request.text();
        let incoming: LockInfo;
        try {
            incoming = JSON.parse(body) as LockInfo;
            if (!incoming?.ID) return jsonError(400, "Missing lock ID");
        } catch {
            return jsonError(400, "Invalid lock body");
        }

        span.setAttribute(REQ_LOCK_ID, incoming.ID);
        const existing = await getLock(db, name);
        if (existing) {
            span.setAttribute(DB_LOCK_ID, existing.ID);
            return lockedResponse(existing);
        }

        try {
            await db.prepare("INSERT INTO tofu_locks (name, lock_info, created_at) VALUES (?1, ?2, datetime('now'))").bind(name, body).run();
            return new Response("OK", { status: 200 });
        } catch {
            //Someone was more lucky than you're
            const again = await getLock(db, name);
            if (again) {
                span.setAttribute(DB_LOCK_ID, again.ID);
                return lockedResponse(again);
            }
            return jsonError(500, "Failed to acquire lock");
        }
    });
}

///UNLOCK – require matching lock ID when body is present
async function unlockState(request: Request, db: D1Database, name: string, ctx: ExecutionContext): Promise<Response> {
    return ctx.tracing.startActiveSpan("tofu-delete-state", async (span) => {
        const body = await request.text().catch(() => "");

        if (body) {
            try {
                const incoming = JSON.parse(body) as LockInfo;
                span.setAttribute(REQ_LOCK_ID, incoming.ID);
                const existing = await getLock(db, name);
                if (existing !== null) {
                    span.setAttribute(DB_LOCK_ID, existing.ID);
                    if (existing.ID !== incoming.ID) {
                        return lockedResponse(existing);
                    }
                }
            } catch {
                // ignore malformed body for force-unlock
            }
        }

        await db.prepare("DELETE FROM tofu_locks WHERE name = ?1").bind(name).run();
        return new Response("OK", { status: 200 });
    });
}

async function getLock(db: D1Database, name: string): Promise<LockInfo | null> {
    const row = await db.prepare("SELECT lock_info FROM tofu_locks WHERE name = ?1").bind(name).first<{ lock_info: string }>();

    if (!row) return null;
    try {
        return JSON.parse(row.lock_info) as LockInfo;
    } catch {
        throw new Error("Corrupt lock_info in database");
    }
}

function lockedResponse(lock: LockInfo): Response {
    return new Response(JSON.stringify(lock), {
        status: 423,
        headers: { "Content-Type": "application/json" },
    });
}

function jsonError(status: number, message: string): Response {
    return new Response(JSON.stringify({ error: message }), {
        status,
        headers: { "Content-Type": "application/json" },
    });
}
