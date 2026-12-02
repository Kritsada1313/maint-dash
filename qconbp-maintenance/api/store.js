import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const SERVER_VERSION = "2.1.0-supabase";
const REQUIRE_AUTH = process.env.REQUIRE_AUTH !== "false";
const API_KEY = process.env.API_KEY || "";

let _supabase = null;
function getSupabase() {
  if (_supabase) return _supabase;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) {
    throw new Error("ยังไม่ได้ตั้งค่า SUPABASE_URL หรือ SUPABASE_SERVICE_ROLE_KEY บน Vercel");
  }
  _supabase = createClient(url, key, {
    auth: { persistSession: false, autoRefreshToken: false }
  });
  return _supabase;
}

/* ================= helpers ================= */
function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(pin), salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPin(pin, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, hex] = stored.split(":");
  const derived = crypto.scryptSync(String(pin), salt, 64);
  const expected = Buffer.from(hex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function sha256(str) {
  return crypto.createHash("sha256").update(String(str)).digest("hex");
}

function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function formatThaiDateTime(iso) {
  if (!iso) return "";
  try {
    return new Intl.DateTimeFormat("th-TH", {
      timeZone: "Asia/Bangkok",
      dateStyle: "short",
      timeStyle: "short"
    }).format(new Date(iso));
  } catch {
    return String(iso).slice(0, 16).replace("T", " ");
  }
}

async function parseBody(req) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") {
      return req.body.trim() ? JSON.parse(req.body) : {};
    }
    if (Buffer.isBuffer(req.body)) {
      const s = req.body.toString("utf8").trim();
      return s ? JSON.parse(s) : {};
    }
    if (typeof req.body === "object") return req.body;
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

async function getLatestVersion(sb) {
  const { data, error } = await sb
    .from("qcbp_docs")
    .select("version")
    .order("version", { ascending: false })
    .limit(1);
  if (error) throw error;
  return data && data.length ? Number(data[0].version) : 0;
}

async function createSession(sb, username, ttlDays) {
  const days = Math.max(1, Math.min(30, Number(ttlDays) || 7));
  const token = makeToken();
  const tokenHash = sha256(token);
  const expiresAt = new Date(Date.now() + days * 86400000).toISOString();
  const { error } = await sb.from("qcbp_sessions").insert({
    token_hash: tokenHash,
    username,
    expires_at: expiresAt
  });
  if (error) throw error;
  return token;
}

async function resolveSession(sb, token) {
  if (!token) return null;
  const tokenHash = sha256(token);
  const { data: sess, error: sErr } = await sb
    .from("qcbp_sessions")
    .select("username, expires_at")
    .eq("token_hash", tokenHash)
    .maybeSingle();
  if (sErr || !sess) return null;
  if (new Date(sess.expires_at).getTime() <= Date.now()) {
    await sb.from("qcbp_sessions").delete().eq("token_hash", tokenHash);
    return null;
  }
  const { data: user, error: uErr } = await sb
    .from("qcbp_users")
    .select("username, name, role, active")
    .eq("username", sess.username)
    .maybeSingle();
  if (uErr || !user || !user.active) return null;
  return {
    tokenHash,
    user: { username: user.username, name: user.name, role: user.role }
  };
}

function isValidPath(p) {
  return typeof p === "string" && p.length > 0 && p.length <= 240;
}

function escapeLike(str) {
  return String(str).replace(/[%_\\]/g, "\\$&");
}

/* ================= main handler ================= */
export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  let body;
  try {
    body = await parseBody(req);
  } catch {
    return res.status(400).json({ error: "ข้อมูล JSON ไม่ถูกต้อง" });
  }

  const op = String(body.op || "");
  if (API_KEY && body.key !== API_KEY) {
    return res.status(200).json({ error: "รหัสลับ (API Key) ไม่ถูกต้อง" });
  }

  try {
    const sb = getSupabase();

    /* ---------- 1. ping ---------- */
    if (op === "ping") {
      if (!REQUIRE_AUTH) {
        return res.status(200).json({
          ok: true,
          version: SERVER_VERSION,
          auth: false,
          needsSetup: false
        });
      }
      const { count, error } = await sb
        .from("qcbp_users")
        .select("username", { count: "exact", head: true });
      if (error) throw error;
      return res.status(200).json({
        ok: true,
        version: SERVER_VERSION,
        auth: true,
        needsSetup: (count || 0) === 0
      });
    }

    /* ---------- 2. bootstrap (สร้างแอดมินคนแรก) ---------- */
    if (op === "bootstrap") {
      const username = String(body.username || "").trim().toLowerCase();
      const pin = String(body.pin || "");
      const name = String(body.name || username).trim();
      if (!/^[a-z0-9._-]{2,32}$/.test(username)) {
        return res.status(200).json({ error: "ชื่อผู้ใช้ต้องเป็นภาษาอังกฤษ/ตัวเลข 2–32 ตัว ไม่มีเว้นวรรค" });
      }
      if (pin.length < 4) {
        return res.status(200).json({ error: "รหัสผ่านต้องมีอย่างน้อย 4 ตัว" });
      }
      const { count, error: cErr } = await sb
        .from("qcbp_users")
        .select("username", { count: "exact", head: true });
      if (cErr) throw cErr;
      if ((count || 0) > 0) {
        return res.status(200).json({ error: "มีบัญชีผู้ดูแลในระบบแล้ว กรุณาเข้าสู่ระบบปกติ" });
      }
      const nowIso = new Date().toISOString();
      const { error: iErr } = await sb.from("qcbp_users").insert({
        username,
        name,
        role: "admin",
        pin_hash: hashPin(pin),
        active: true,
        last_login: nowIso,
        updated_at: nowIso
      });
      if (iErr) throw iErr;
      const token = await createSession(sb, username, body.ttlDays);
      return res.status(200).json({
        ok: true,
        token,
        user: { username, name, role: "admin" }
      });
    }

    /* ---------- 3. login ---------- */
    if (op === "login") {
      const username = String(body.username || "").trim().toLowerCase();
      const pin = String(body.pin || "");
      if (!username || !pin) {
        return res.status(200).json({ error: "กรอกชื่อผู้ใช้และรหัสผ่านให้ครบ" });
      }
      const { data: user, error: uErr } = await sb
        .from("qcbp_users")
        .select("*")
        .eq("username", username)
        .maybeSingle();
      if (uErr) throw uErr;
      if (!user || !user.active) {
        return res.status(200).json({ error: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง" });
      }
      if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
        const mins = Math.ceil((new Date(user.locked_until).getTime() - Date.now()) / 60000);
        return res.status(200).json({ error: `บัญชีถูกล็อกชั่วคราว ลองใหม่อีก ${mins} นาที หรือให้ผู้ดูแลรีเซ็ตรหัส` });
      }
      if (!verifyPin(pin, user.pin_hash)) {
        const fails = (user.failed_attempts || 0) + 1;
        const lockedUntil = fails >= 5 ? new Date(Date.now() + 15 * 60000).toISOString() : null;
        await sb
          .from("qcbp_users")
          .update({ failed_attempts: fails, locked_until: lockedUntil, updated_at: new Date().toISOString() })
          .eq("username", username);
        return res.status(200).json({
          error: lockedUntil
            ? "ใส่รหัสผิดเกิน 5 ครั้ง บัญชีถูกล็อก 15 นาที"
            : "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"
        });
      }
      const nowIso = new Date().toISOString();
      await sb
        .from("qcbp_users")
        .update({ failed_attempts: 0, locked_until: null, last_login: nowIso, updated_at: nowIso })
        .eq("username", username);
      const token = await createSession(sb, username, body.ttlDays);
      return res.status(200).json({
        ok: true,
        token,
        user: { username: user.username, name: user.name, role: user.role }
      });
    }

    /* ---------- 4. logout ---------- */
    if (op === "logout") {
      if (body.token) {
        await sb.from("qcbp_sessions").delete().eq("token_hash", sha256(body.token));
      }
      return res.status(200).json({ ok: true });
    }

    /* ---------- Auth guard for all remaining operations ---------- */
    let session = null;
    if (REQUIRE_AUTH || ["me", "setPin", "users", "saveUser", "delUser"].includes(op)) {
      session = await resolveSession(sb, body.token);
      if (!session) {
        return res.status(200).json({ error: "auth" });
      }
    }

    /* ---------- 5. me ---------- */
    if (op === "me") {
      return res.status(200).json({ ok: true, user: session.user });
    }

    /* ---------- 6. setPin ---------- */
    if (op === "setPin") {
      const oldPin = String(body.oldPin || "");
      const newPin = String(body.newPin || "");
      if (newPin.length < 4) {
        return res.status(200).json({ error: "รหัสใหม่ต้องมีอย่างน้อย 4 ตัว" });
      }
      const { data: user, error: uErr } = await sb
        .from("qcbp_users")
        .select("pin_hash")
        .eq("username", session.user.username)
        .maybeSingle();
      if (uErr || !user) return res.status(200).json({ error: "auth" });
      if (!verifyPin(oldPin, user.pin_hash)) {
        return res.status(200).json({ error: "รหัสเดิมไม่ถูกต้อง" });
      }
      const { error: upErr } = await sb
        .from("qcbp_users")
        .update({ pin_hash: hashPin(newPin), updated_at: new Date().toISOString() })
        .eq("username", session.user.username);
      if (upErr) throw upErr;
      // ตัดเซสชันเครื่องอื่นทั้งหมด เหลือเฉพาะเครื่องปัจจุบัน
      await sb
        .from("qcbp_sessions")
        .delete()
        .eq("username", session.user.username)
        .neq("token_hash", session.tokenHash);
      return res.status(200).json({ ok: true });
    }

    /* ---------- 7. users (admin only) ---------- */
    if (op === "users") {
      if (session.user.role !== "admin") {
        return res.status(200).json({ error: "ต้องเป็นสิทธิ์ผู้ดูแลเท่านั้น" });
      }
      const { data, error } = await sb
        .from("qcbp_users")
        .select("username, name, role, active, locked_until, last_login")
        .order("role", { ascending: true })
        .order("username", { ascending: true });
      if (error) throw error;
      const now = Date.now();
      return res.status(200).json({
        ok: true,
        users: (data || []).map((u) => ({
          username: u.username,
          name: u.name,
          role: u.role,
          active: !!u.active,
          locked: !!(u.locked_until && new Date(u.locked_until).getTime() > now),
          lastLogin: formatThaiDateTime(u.last_login)
        }))
      });
    }

    /* ---------- 8. saveUser (admin only) ---------- */
    if (op === "saveUser") {
      if (session.user.role !== "admin") {
        return res.status(200).json({ error: "ต้องเป็นสิทธิ์ผู้ดูแลเท่านั้น" });
      }
      const username = String(body.username || "").trim().toLowerCase();
      if (!/^[a-z0-9._-]{2,32}$/.test(username)) {
        return res.status(200).json({ error: "ชื่อผู้ใช้ต้องเป็นภาษาอังกฤษ/ตัวเลข 2–32 ตัว ไม่มีเว้นวรรค" });
      }
      const name = String(body.name || username).trim();
      const role = body.role === "admin" ? "admin" : "user";
      const active = body.active !== false;
      const pin = body.pin ? String(body.pin) : "";

      const { data: existing, error: exErr } = await sb
        .from("qcbp_users")
        .select("username, role, active")
        .eq("username", username)
        .maybeSingle();
      if (exErr) throw exErr;

      if (existing) {
        if (username === session.user.username && (!active || role !== "admin")) {
          const { count } = await sb
            .from("qcbp_users")
            .select("username", { count: "exact", head: true })
            .eq("role", "admin")
            .eq("active", true)
            .neq("username", username);
          if ((count || 0) === 0) {
            return res.status(200).json({ error: "ไม่สามารถปิดใช้งานหรือลดสิทธิ์ผู้ดูแลคนสุดท้ายได้" });
          }
        }
        const patch = { name, role, active, updated_at: new Date().toISOString() };
        if (pin) {
          if (pin.length < 4) return res.status(200).json({ error: "รหัสผ่านต้องมีอย่างน้อย 4 ตัว" });
          patch.pin_hash = hashPin(pin);
          patch.failed_attempts = 0;
          patch.locked_until = null;
        }
        const { error: uErr } = await sb.from("qcbp_users").update(patch).eq("username", username);
        if (uErr) throw uErr;
        if (pin || !active) {
          await sb.from("qcbp_sessions").delete().eq("username", username);
        }
      } else {
        if (pin.length < 4) {
          return res.status(200).json({ error: "กรุณากำหนดรหัสผ่านอย่างน้อย 4 ตัวสำหรับบัญชีใหม่" });
        }
        const { error: iErr } = await sb.from("qcbp_users").insert({
          username,
          name,
          role,
          pin_hash: hashPin(pin),
          active,
          updated_at: new Date().toISOString()
        });
        if (iErr) throw iErr;
      }
      return res.status(200).json({ ok: true });
    }

    /* ---------- 9. delUser (admin only) ---------- */
    if (op === "delUser") {
      if (session.user.role !== "admin") {
        return res.status(200).json({ error: "ต้องเป็นสิทธิ์ผู้ดูแลเท่านั้น" });
      }
      const username = String(body.username || "").trim().toLowerCase();
      if (!username) return res.status(200).json({ error: "ไม่ระบุชื่อผู้ใช้" });
      if (username === session.user.username) {
        return res.status(200).json({ error: "ไม่สามารถลบบัญชีที่กำลังใช้งานอยู่ได้" });
      }
      const { error } = await sb.from("qcbp_users").delete().eq("username", username);
      if (error) throw error;
      return res.status(200).json({ ok: true });
    }

    /* ---------- 10. get ---------- */
    if (op === "get") {
      if (!isValidPath(body.path)) return res.status(200).json({ error: "path ไม่ถูกต้อง" });
      const { data, error } = await sb
        .from("qcbp_docs")
        .select("data, version, deleted")
        .eq("path", body.path)
        .maybeSingle();
      if (error) throw error;
      if (!data || data.deleted) {
        return res.status(200).json({ exists: false, version: 0, data: null });
      }
      return res.status(200).json({ exists: true, version: Number(data.version), data: data.data });
    }

    /* ---------- 11. set ---------- */
    if (op === "set") {
      if (!isValidPath(body.path)) return res.status(200).json({ error: "path ไม่ถูกต้อง" });
      const ifVer =
        body.ifVersion !== undefined && body.ifVersion !== null ? Number(body.ifVersion) : null;
      const { data, error } = await sb.rpc("qcbp_set_doc", {
        p_path: body.path,
        p_data: body.data ?? {},
        p_if_version: ifVer,
        p_deleted: false
      });
      if (error) throw error;
      const row = Array.isArray(data) ? data[0] : data;
      return res.status(200).json({ ok: !!(row && row.ok), version: Number(row?.version || 0) });
    }

    /* ---------- 12. del ---------- */
    if (op === "del") {
      if (!isValidPath(body.path)) return res.status(200).json({ error: "path ไม่ถูกต้อง" });
      const { data, error } = await sb.rpc("qcbp_set_doc", {
        p_path: body.path,
        p_data: null,
        p_if_version: null,
        p_deleted: true
      });
      if (error) throw error;
      const row = Array.isArray(data) ? data[0] : data;
      return res.status(200).json({ ok: true, version: Number(row?.version || 0) });
    }

    /* ---------- 13. list ---------- */
    if (op === "list") {
      const prefix = String(body.prefix || "");
      const { data, error } = await sb
        .from("qcbp_docs")
        .select("path, data, version")
        .eq("deleted", false)
        .like("path", `${escapeLike(prefix)}%`);
      if (error) throw error;
      const now = await getLatestVersion(sb);
      return res.status(200).json({
        now,
        docs: (data || []).map((d) => ({
          path: d.path,
          data: d.data,
          version: Number(d.version)
        }))
      });
    }

    /* ---------- 14. poll ---------- */
    if (op === "poll") {
      const since = Math.max(0, Number(body.since) || 0);
      const { data, error } = await sb
        .from("qcbp_docs")
        .select("path, data, version, deleted")
        .gt("version", since)
        .order("version", { ascending: true })
        .limit(500);
      if (error) throw error;
      const changes = (data || []).map((d) => ({
        path: d.path,
        data: d.data,
        version: Number(d.version),
        deleted: !!d.deleted
      }));
      const now = changes.length ? changes[changes.length - 1].version : await getLatestVersion(sb);
      return res.status(200).json({ now, changes });
    }

    return res.status(200).json({ error: `ไม่รู้จักคำสั่ง: ${op}` });
  } catch (err) {
    console.error("store error:", err);
    return res.status(500).json({ error: err.message || "เกิดข้อผิดพลาดฝั่งเซิร์ฟเวอร์" });
  }
}
