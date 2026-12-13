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
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const REQ_LOCK_ID = "req.lock_id";
const DB_LOCK_ID = "db.lock_id";
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB — max D1 text field size

class BodyTooLargeError extends Error {
    name = "BodyTooLargeError";
    constructor(private readonly limit: number) {
        super();
    }

    response(): Response {
        return jsonError(413, `Request body cannot be greater than ${this.limit} bytes`);
    }
}

function isLockInfo(data: unknown): data is LockInfo {
    return typeof data === "object" && data !== null && "ID" in data && typeof data["ID"] === "string";
}

async function readBodyWithLimit(request: Request, maxBytes: number): Promise<string> {
    if (!request.body) {
        return "";
    }

    const reader = request.body.getReader() as ReadableStreamDefaultReader<Uint8Array<ArrayBufferLike>>; // oxlint-disable-line no-unsafe-type-assertion
    const chunks: Array<Uint8Array> = [];
    let total = 0;

    while (true) {
        const { done, value } = await reader.read();
        if (done || value === undefined) {
            break;
        }
        total += value.byteLength;
        if (total > maxBytes) {
            await reader.cancel(); // stop consuming
            throw new BodyTooLargeError(maxBytes);
        }
        chunks.push(value);
    }

    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
        out.set(c, offset);
        offset += c.byteLength;
    }
    return UTF8_DECODER.decode(out);
}

export default {
    ///Entry point
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        try {
            let userAgent = request.headers.get("user-agent");
            if (!userAgent) {
                return jsonError(400, "Invalid client");
            }

            userAgent = userAgent.toLowerCase();
            if (userAgent.length === 0 || (userAgent.includes("terraform") && userAgent.includes("opentofu"))) {
                return jsonError(400, "Invalid client");
            }

            const url = new URL(request.url);
            // Expect /:name  (first path segment = state name)
            const name = url.pathname.replaceAll(/^\/+|\/+$/g, "");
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
                    return await getState(env.DB, name, ctx);
                case "POST":
                    return await updateState(request, env.DB, name, url, ctx);
                case "DELETE":
                    return await deleteState(env.DB, name, ctx);
                case "LOCK":
                    return await lockState(request, env.DB, name, ctx);
                case "UNLOCK":
                    return await unlockState(request, env.DB, name, ctx);
                default:
                    return jsonError(405, "Method Not Allowed");
            }
        } catch (error) {
            const message = error instanceof Error ? error.message : "Internal error";
            return jsonError(500, message);
        }
    },
};

function extractBasicAuth(request: Request): { username: string; token: string } | null {
    const auth = request.headers.get("Authorization");
    if (auth === null) {
        return null;
    }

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
    if (colon <= 0) {
        return null;
    }

    const username = decoded.slice(0, colon);
    const token = decoded.slice(colon + 1);
    if (!username || !token) {
        return null;
    }

    return { username, token };
}

///Verify request is authorized with basic auth
async function authorize(request: Request, env: Env): Promise<boolean> {
    const parsed = extractBasicAuth(request);
    if (!parsed) {
        return false;
    }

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
        let body;
        try {
            body = await readBodyWithLimit(request, MAX_BODY_BYTES);
        } catch (error) {
            if (error instanceof BodyTooLargeError) {
                return error.response();
            } else if (error instanceof TypeError) {
                return jsonError(400, "Not a valid utf-8 payload");
            }
            throw error;
        }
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
    return ctx.tracing.startActiveSpan("tofu-lock-state", async (span) => {
        const body = await request.text();
        const incoming: unknown = JSON.parse(body);
        if (!isLockInfo(incoming)) {
            return jsonError(400, "Invalid request's lock info");
        }
        if (!incoming.ID) {
            return jsonError(400, "Missing lock ID", incoming);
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
    return ctx.tracing.startActiveSpan("tofu-unlock-state", async (span) => {
        const body = await request.text().catch(() => "");

        //Allow force unlock if body is not set
        //Not sure how tofu actually handles force unlock
        if (body) {
            const incoming: unknown = JSON.parse(body);
            if (!isLockInfo(incoming)) {
                return jsonError(400, "Invalid request's lock info");
            }

            span.setAttribute(REQ_LOCK_ID, incoming.ID);
            const existing = await getLock(db, name);
            if (existing !== null) {
                span.setAttribute(DB_LOCK_ID, existing.ID);
                if (existing.ID !== incoming.ID) {
                    return lockedResponse(existing);
                }
            }
        }

        await db.prepare("DELETE FROM tofu_locks WHERE name = ?1").bind(name).run();
        return new Response("OK", { status: 200 });
    });
}

async function getLock(db: Readonly<D1Database>, name: string): Promise<LockInfo | null> {
    const row = await db.prepare("SELECT lock_info FROM tofu_locks WHERE name = ?1").bind(name).first<{ lock_info: string }>();

    if (!row) {
        return null;
    }
    const info: unknown = JSON.parse(row.lock_info);
    if (!isLockInfo(info)) {
        throw new Error("Corrupt lock_info in database");
    }
    return info;
}

function lockedResponse(lock: Readonly<LockInfo>): Response {
    return new Response(JSON.stringify(lock), {
        status: 423,
        headers: { "Content-Type": "application/json" },
    });
}

function jsonError(status: number, message: string, details?: unknown): Response {
    const payload = details === null ? { error: message } : { error: message, details };
    return new Response(JSON.stringify(payload), {
        status,
        headers: { "Content-Type": "application/json" },
    });
}
