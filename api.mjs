import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const E = (m, s = 400) => J({ error: m }, s);
const sign = p => crypto.createHmac("sha256", process.env.AUTH_SECRET || "").update(p).digest("base64url");
const hs = v => crypto.createHash("sha256").update(String(v ?? "")).digest();
const same = (a, b) => crypto.timingSafeEqual(hs(a), hs(b));
const str = (v, n) => String(v ?? "").trim().slice(0, n);
const mk = () => { const p = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 36e5 })).toString("base64url"); return p + "." + sign(p); };
function authed(req) {
  const [p, s] = (req.headers.get("authorization") || "").replace("Bearer ", "").split(".");
  if (!p || !s || !process.env.AUTH_SECRET) return false;
  const a = Buffer.from(s), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try { return JSON.parse(Buffer.from(p, "base64url").toString()).exp > Date.now(); } catch { return false; }
}

export default async (req) => {
  const [r, id] = new URL(req.url).pathname.replace(/^\/api\//, "").split("/");
  const m = req.method;
  const site = getStore("site"), orders = getStore("orders"), imgs = getStore("imgs");
  const body = async () => { try { return await req.json(); } catch { return {}; } };

  // ---- عام ----
  if (r === "site" && m === "GET") return J(await site.get("main", { type: "json" }));

  if (r === "img" && m === "GET") {
    if (!/^[a-z0-9]+$/.test(id || "")) return E("not found", 404);
    const x = await imgs.getWithMetadata(id, { type: "arrayBuffer" });
    if (!x) return E("not found", 404);
    return new Response(x.data, { headers: { "content-type": x.metadata?.type || "image/jpeg", "cache-control": "public, max-age=31536000, immutable" } });
  }

  if (r === "order" && m === "POST") {
    const b = await body();
    const name = str(b.name, 80), phone = str(b.phone, 30), address = str(b.address, 300);
    if (!name || !phone || !address || !Array.isArray(b.items) || !b.items.length) return E("بيانات ناقصة");
    const cat = (await site.get("main", { type: "json" }))?.products || [];
    const items = b.items.slice(0, 50).map(i => {
      const p = cat.find(x => String(x.id) === String(i.id));   // السعر الحقيقي من السيرفر
      return { name: str(p ? p.name : i.name, 120), price: Number(p ? p.price : i.price) || 0, qty: Math.min(99, Math.max(1, parseInt(i.qty) || 1)) };
    });
    const total = items.reduce((a, i) => a + i.price * i.qty, 0);
    const n = (Number(await site.get("seq")) || 0) + 1;
    await site.set("seq", String(n));
    const o = { id: Date.now().toString(36) + crypto.randomBytes(3).toString("hex"), n, date: new Date().toISOString(), name, phone, address, note: str(b.note, 300), items, total, status: "جديد" };
    await orders.setJSON(o.id, o);
    return J({ ok: true, n });
  }

  if (r === "login" && m === "POST") {
    if (!process.env.ADMIN_USER || !process.env.ADMIN_PASS || !process.env.AUTH_SECRET)
      return E("لسه ما اتضبطتش ADMIN_USER و ADMIN_PASS و AUTH_SECRET على Netlify", 500);
    const b = await body();
    const okU = same(b.user, process.env.ADMIN_USER), okP = same(b.pass, process.env.ADMIN_PASS);
    if (okU && okP) return J({ token: mk() });
    await new Promise(r => setTimeout(r, 1000));
    return E("اسم المستخدم أو كلمة السر غلط", 401);
  }

  // ---- للأدمن فقط ----
  if (!authed(req)) return E("غير مصرح", 401);

  if (r === "orders" && m === "GET") {
    const { blobs } = await orders.list();
    const all = (await Promise.all(blobs.map(b => orders.get(b.key, { type: "json" })))).filter(Boolean);
    return J(all.sort((a, b) => b.date.localeCompare(a.date)));
  }

  if (r === "order" && /^[a-z0-9]+$/.test(id || "")) {
    if (m === "DELETE") { await orders.delete(id); return J({ ok: true }); }
    if (m === "PATCH") {
      const b = await body(), o = await orders.get(id, { type: "json" });
      if (!o || !["جديد", "تم التأكيد", "تم التسليم", "ملغي"].includes(b.status)) return E("طلب غير صالح");
      o.status = b.status; await orders.setJSON(id, o); return J({ ok: true });
    }
  }

  if (r === "site" && m === "PUT") {
    const b = await body();
    if (!b.s || !Array.isArray(b.products)) return E("بيانات غير صالحة");
    await site.setJSON("main", { s: b.s, products: b.products });
    return J({ ok: true });
  }

  if (r === "img" && m === "POST") {
    const b = await body(), mt = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(b.data || "");
    if (!mt) return E("صورة غير صالحة");
    const buf = Buffer.from(mt[2], "base64");
    if (buf.length > 4e6) return E("الصورة كبيرة");
    const key = Date.now().toString(36) + crypto.randomBytes(4).toString("hex");
    await imgs.set(key, buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), { metadata: { type: mt[1] } });
    return J({ url: "/api/img/" + key });
  }

  return E("not found", 404);
};

export const config = { path: "/api/*" };
