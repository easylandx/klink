// Klink Worker: stores only encrypted messages. One Durable Object (SQLite) per chat.
// Deploy:  npx wrangler deploy      (keep name = "klink" so the URL stays the same)

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "x-auth, content-type",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-max-age": "86400",
};
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { ...CORS, "content-type": "application/json", "cache-control": "no-store" },
  });

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    try {
      const url = new URL(req.url);
      if (url.pathname === "/") return new Response("Klink worker OK", { headers: CORS });
      const m = url.pathname.match(/^\/api\/([\w-]{6,32})\/(send|msgs)$/);
      if (!m) return json({ error: "not found" }, 404);
      const stub = env.ROOM.get(env.ROOM.idFromName(m[1]));
      const r = await stub.fetch(req);
      return new Response(r.body, {
        status: r.status,
        headers: { ...CORS, "content-type": "application/json", "cache-control": "no-store" },
      });
    } catch (e) {
      return json({ error: String((e && e.message) || e) }, 500);
    }
  },
};

const KEEP_MS = 90 * 24 * 3600 * 1000; // chats are kept 90 days after the last message

export class Room {
  constructor(state) {
    this.state = state;
    this.sql = state.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS msgs (k TEXT PRIMARY KEY, iv TEXT NOT NULL, ct TEXT NOT NULL)");
  }

  async fetch(req) {
    const url = new URL(req.url);
    const op = url.pathname.endsWith("/send") ? "send" : "msgs";
    const auth = req.headers.get("x-auth") || "";
    if (!/^[0-9a-f]{64}$/.test(auth)) return json({ error: "auth" }, 401);
    const row = this.sql.exec("SELECT v FROM meta WHERE k = 'auth'").toArray()[0];

    if (op === "msgs") {
      if (!row) return json({ error: "not found" }, 404);
      if (row.v !== auth) return json({ error: "denied" }, 403);
      const after = url.searchParams.get("after") || "";
      const msgs = this.sql.exec("SELECT k, iv, ct FROM msgs WHERE k > ? ORDER BY k LIMIT 200", after).toArray();
      return json({ msgs });
    }

    if (req.method !== "POST") return json({ error: "method" }, 405);
    if (row && row.v !== auth) return json({ error: "denied" }, 403);
    const text = await req.text();
    if (text.length > 1500000) return json({ error: "too large" }, 413);
    let b;
    try { b = JSON.parse(text); } catch { return json({ error: "bad json" }, 400); }
    if (!b || typeof b.iv !== "string" || typeof b.ct !== "string") return json({ error: "bad body" }, 400);

    // first message creates the chat and fixes its auth hash
    const row2 = this.sql.exec("SELECT v FROM meta WHERE k = 'auth'").toArray()[0];
    if (row2 && row2.v !== auth) return json({ error: "denied" }, 403);
    if (!row2) this.sql.exec("INSERT INTO meta (k, v) VALUES ('auth', ?)", auth);
    const last = this.sql.exec("SELECT MAX(k) AS k FROM msgs").toArray()[0]?.k || "";
    const ts = Math.max(Date.now(), (parseInt(last, 10) || 0) + 1);
    const k = String(ts).padStart(13, "0");
    this.sql.exec("INSERT INTO msgs (k, iv, ct) VALUES (?, ?, ?)", k, b.iv, b.ct);
    await this.state.storage.setAlarm(Date.now() + KEEP_MS);
    return json({ k });
  }

  async alarm() {
    await this.state.storage.deleteAll();
  }
}
