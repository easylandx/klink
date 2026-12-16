// Klink Worker (Cloudflare). Bindings needed: a KV namespace named KLINK.
// Messages arrive already encrypted by the browser; this only stores unreadable data.
const TTL = 60 * 60 * 24 * 90; // chats are kept 90 days
export default {
  async fetch(req, env) {
    const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type,x-auth", "access-control-allow-methods": "GET,POST,OPTIONS" };
    const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...cors, "content-type": "application/json" } });
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    const u = new URL(req.url);
    const m = u.pathname.match(/^\/api\/([\w-]{6,32})\/(msgs|send)$/);
    if (!m) return J({ ok: true, app: "klink" });
    const id = m[1], auth = req.headers.get("x-auth") || "";
    if (!/^[a-f0-9]{64}$/.test(auth)) return J({ error: "auth" }, 401);
    const hk = "h:" + id;
    let head = await env.KLINK.get(hk, "json"); // { auth, keys: [...] }
    if (head && head.auth !== auth) return J({ error: "auth" }, 403);

    if (m[2] === "send") {
      if (req.method !== "POST") return J({ error: "method" }, 405);
      const raw = await req.text();
      if (raw.length > 3000000) return J({ error: "too big" }, 413);
      let b; try { b = JSON.parse(raw); } catch { return J({ error: "bad" }, 400); }
      if (typeof b.iv !== "string" || typeof b.ct !== "string") return J({ error: "bad" }, 400);
      const k = "m:" + id + ":" + String(Date.now()).padStart(13, "0") + "-" + Math.random().toString(36).slice(2, 6);
      await env.KLINK.put(k, JSON.stringify({ iv: b.iv, ct: b.ct }), { expirationTtl: TTL });
      head = head || { auth, keys: [] };
      head.keys = [...head.keys, k].slice(-300);
      await env.KLINK.put(hk, JSON.stringify(head), { expirationTtl: TTL });
      return J({ k });
    }

    if (!head) return J({ error: "none" }, 404);
    const after = u.searchParams.get("after") || "";
    let keys = head.keys.filter(k => k > after);
    keys = after ? keys.slice(0, 50) : keys.slice(-100);
    const msgs = (await Promise.all(keys.map(async k => {
      const v = await env.KLINK.get(k, "json");
      return v ? { k, iv: v.iv, ct: v.ct } : null;
    }))).filter(Boolean);
    return J({ msgs });
  }
};
