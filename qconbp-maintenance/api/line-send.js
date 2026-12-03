import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const REQUIRE_AUTH = process.env.REQUIRE_AUTH !== "false";
const API_KEY = process.env.API_KEY || "";

const THAI_DAYS = ["อาทิตย์", "จันทร์", "อังคาร", "พุธ", "พฤหัสบดี", "ศุกร์", "เสาร์"];
const THAI_MONTHS = ["ม.ค.", "ก.พ.", "มี.ค.", "เม.ย.", "พ.ค.", "มิ.ย.", "ก.ค.", "ส.ค.", "ก.ย.", "ต.ค.", "พ.ย.", "ธ.ค."];
const TYPE_META = {
  EM: { label: "EM", name: "ซ่อมฉุกเฉิน", color: "#BE3D2A" },
  PM: { label: "PM", name: "ตามแผน PM", color: "#1D6E8E" },
  CM: { label: "CM", name: "ซ่อมแก้ไข CM", color: "#37796A" },
  PJ: { label: "PJ", name: "ปรับปรุง/ติดตั้ง", color: "#63558F" },
  SV: { label: "SV", name: "ช่วยงาน/สนับสนุน", color: "#A2711A" },
  OT: { label: "OT", name: "อื่นๆ", color: "#66727B" }
};
const STATUS_MAP = { done: "เสร็จแล้ว", open: "ยังไม่เสร็จ", wait: "รออะไหล่", hold: "รอหยุดเครื่อง" };
const PM_STATUS_MAP = { new: "ยังไม่แก้", doing: "กำลังแก้", wait: "รออะไหล่", done: "แก้แล้ว" };
const LEAVE_IDS = ["vac", "sick", "biz", "leave"];

let _supabase = null;
function getSupabase() {
  if (_supabase) return _supabase;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error("ยังไม่ได้ตั้งค่า SUPABASE_URL หรือ SUPABASE_SERVICE_ROLE_KEY");
  _supabase = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
  return _supabase;
}

function sha256(str) {
  return crypto.createHash("sha256").update(String(str)).digest("hex");
}

async function resolveSession(sb, token) {
  if (!token) return null;
  const tokenHash = sha256(token);
  const { data: sess } = await sb
    .from("qcbp_sessions")
    .select("username, expires_at")
    .eq("token_hash", tokenHash)
    .maybeSingle();
  if (!sess || new Date(sess.expires_at).getTime() <= Date.now()) return null;
  const { data: user } = await sb
    .from("qcbp_users")
    .select("username, name, role, active")
    .eq("username", sess.username)
    .maybeSingle();
  if (!user || !user.active) return null;
  return user;
}

async function parseBody(req) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") return req.body.trim() ? JSON.parse(req.body) : {};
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

function pkey(k) {
  const [y, m, d] = String(k).split("-").map(Number);
  return new Date(y, (m || 1) - 1, d || 1);
}

function thDateFull(k) {
  const d = pkey(k);
  return `วัน${THAI_DAYS[d.getDay()]}ที่ ${d.getDate()} ${THAI_MONTHS[d.getMonth()]} ${d.getFullYear() + 543}`;
}

function thDateShort(k) {
  if (!k) return "";
  const d = pkey(k);
  return `${d.getDate()} ${THAI_MONTHS[d.getMonth()]} ${String(d.getFullYear() + 543).slice(-2)}`;
}

function toMin(h) {
  if (!h) return null;
  const [hh, mm] = String(h).split(":");
  return Number(hh) * 60 + (Number(mm) || 0);
}

function span(e) {
  const s = toMin(e.start);
  let en = toMin(e.end);
  if (s === null || en === null) return null;
  if (en <= s || e.next) en += 1440;
  return { s, e: en };
}

function hoursOf(e) {
  const sp = span(e);
  return sp ? (sp.e - sp.s) / 60 : 0;
}

function fmtH(h) {
  if (!h) return "0 ชม.";
  let hh = Math.floor(h);
  let mm = Math.round((h - hh) * 60);
  if (mm === 60) { hh++; mm = 0; }
  return `${hh ? `${hh} ชม.` : ""}${mm ? ` ${mm} น.` : ""}`.trim() || "0 ชม.";
}

function daysBetween(a, b) {
  return Math.round((pkey(b) - pkey(a)) / 86400000);
}

function isPresent(v) {
  return v === "in" || v === "late" || v === "ot";
}

function statCell(value, label, valueColor = "#171C20") {
  return {
    type: "box",
    layout: "vertical",
    flex: 1,
    alignItems: "center",
    contents: [
      { type: "text", text: String(value), weight: "bold", size: "lg", color: valueColor, align: "center" },
      { type: "text", text: label, size: "xxs", color: "#7E8993", align: "center", margin: "xs" }
    ]
  };
}

function buildBoardFlex({ date, entries, attDay, filters, by, appUrl }) {
  const f = filters || {};
  const q = String(f.q || "").trim().toLowerCase();
  const list = (entries || [])
    .filter((e) => {
      if (f.line && e.line !== f.line) return false;
      if (f.type && e.type !== f.type) return false;
      if (q) {
        const hay = `${e.machine || ""} ${e.detail || ""} ${e.note || ""} ${e.jobNo || ""} ${(e.workers || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return span(e) !== null;
    })
    .sort((a, b) => toMin(a.start) - toMin(b.start));

  let manH = 0;
  let openN = 0;
  const workerSet = new Set();
  const byType = {};

  for (const e of list) {
    const h = hoursOf(e);
    const ws = Array.isArray(e.workers) && e.workers.length ? e.workers : ["ไม่ระบุ"];
    ws.forEach((w) => workerSet.add(w));
    manH += h * ws.length;
    if (e.status && e.status !== "done") openN++;
    const t = e.type || "OT";
    if (!byType[t]) byType[t] = { n: 0, h: 0 };
    byType[t].n++;
    byType[t].h += h;
  }

  let came = 0;
  let leave = 0;
  Object.values(attDay || {}).forEach((v) => {
    if (isPresent(v)) came++;
    else if (LEAVE_IDS.includes(v)) leave++;
  });

  const typeChips = Object.entries(byType).map(([tid, info]) => {
    const meta = TYPE_META[tid] || TYPE_META.OT;
    return {
      type: "box",
      layout: "horizontal",
      spacing: "sm",
      alignItems: "center",
      contents: [
        { type: "box", layout: "vertical", width: "8px", height: "8px", cornerRadius: "2px", backgroundColor: meta.color, contents: [] },
        { type: "text", text: `${meta.name}`, size: "xs", color: "#4C575F", flex: 1 },
        { type: "text", text: `${info.n} งาน (${fmtH(info.h)})`, size: "xs", weight: "bold", color: "#171C20", align: "end" }
      ]
    };
  });

  const maxItems = 12;
  const jobRows = list.slice(0, maxItems).map((e) => {
    const meta = TYPE_META[e.type] || TYPE_META.OT;
    const isDone = !e.status || e.status === "done";
    const endTxt = `${e.end || ""}${span(e).e > 1440 ? " (+1)" : ""}`;
    const title = e.machine || meta.name;
    const subParts = [];
    if (e.detail) subParts.push(e.detail);
    const metaParts = [`${e.start}–${endTxt}`, (e.workers || []).join(", ") || "ไม่ระบุ"];
    if (e.line) metaParts.push(e.line);
    if (e.jobNo) metaParts.push(`Job ${e.jobNo}`);
    if (e.parts) metaParts.push("เบิกของ");

    const rowContents = [
      {
        type: "box",
        layout: "horizontal",
        spacing: "sm",
        alignItems: "center",
        contents: [
          {
            type: "box",
            layout: "vertical",
            backgroundColor: meta.color,
            cornerRadius: "4px",
            paddingStart: "6px",
            paddingEnd: "6px",
            paddingTop: "1px",
            paddingBottom: "1px",
            flex: 0,
            contents: [{ type: "text", text: meta.label, size: "xxs", weight: "bold", color: "#FFFFFF" }]
          },
          { type: "text", text: title, size: "sm", weight: "bold", color: "#171C20", flex: 1, wrap: true },
          ...(!isDone
            ? [{ type: "text", text: STATUS_MAP[e.status] || "ค้าง", size: "xxs", weight: "bold", color: "#BE3D2A", flex: 0 }]
            : [])
        ]
      }
    ];

    if (subParts.length) {
      rowContents.push({
        type: "text",
        text: subParts.join(" "),
        size: "xs",
        color: "#4C575F",
        wrap: true,
        maxLines: 2,
        margin: "xs"
      });
    }

    rowContents.push({
      type: "text",
      text: metaParts.join(" · "),
      size: "xxs",
      color: "#7E8993",
      wrap: true,
      margin: "xs"
    });

    return {
      type: "box",
      layout: "vertical",
      backgroundColor: "#F3F5F6",
      cornerRadius: "8px",
      paddingAll: "10px",
      contents: rowContents
    };
  });

  if (list.length > maxItems) {
    jobRows.push({
      type: "text",
      text: `… และอีก ${list.length - maxItems} รายการ (ดูทั้งหมดในระบบ)`,
      size: "xs",
      color: "#7E8993",
      align: "center"
    });
  }

  const bodyContents = [
    {
      type: "box",
      layout: "horizontal",
      backgroundColor: "#F3F5F6",
      cornerRadius: "10px",
      paddingTop: "10px",
      paddingBottom: "10px",
      contents: [
        statCell(list.length, "งานทั้งหมด"),
        statCell(fmtH(manH), "ชั่วโมงคน"),
        statCell(openN, "ยังไม่ปิด", openN > 0 ? "#BE3D2A" : "#37796A"),
        statCell(`${came}/${leave}`, "มา/ลา")
      ]
    }
  ];

  if (typeChips.length) {
    bodyContents.push({ type: "separator", margin: "md", color: "#E2E7EA" });
    bodyContents.push({
      type: "box",
      layout: "vertical",
      spacing: "xs",
      margin: "md",
      contents: typeChips
    });
  }

  bodyContents.push({ type: "separator", margin: "md", color: "#E2E7EA" });
  bodyContents.push({
    type: "text",
    text: list.length ? "รายการปฏิบัติงาน" : "วันนี้ยังไม่มีการลงบันทึกงาน",
    size: "xs",
    weight: "bold",
    color: "#4C575F",
    margin: "md"
  });

  if (jobRows.length) {
    bodyContents.push({
      type: "box",
      layout: "vertical",
      spacing: "sm",
      margin: "sm",
      contents: jobRows
    });
  }

  const bubble = {
    type: "bubble",
    size: "giga",
    header: {
      type: "box",
      layout: "vertical",
      backgroundColor: "#171C20",
      paddingAll: "16px",
      contents: [
        { type: "text", text: "QCONBP MAINTENANCE", size: "xxs", weight: "bold", color: "#E8AA2E" },
        { type: "text", text: "รายงานงานซ่อมบำรุงประจำวัน", size: "lg", weight: "bold", color: "#FFFFFF", margin: "xs" },
        {
          type: "text",
          text: `${thDateFull(date)}${f.line ? ` · สายผลิต ${f.line}` : ""}`,
          size: "xs",
          color: "#CFD6DB",
          margin: "xs"
        }
      ]
    },
    body: {
      type: "box",
      layout: "vertical",
      paddingAll: "14px",
      contents: bodyContents
    },
    footer: {
      type: "box",
      layout: "vertical",
      spacing: "sm",
      paddingAll: "12px",
      contents: [
        ...(appUrl
          ? [{
              type: "button",
              style: "primary",
              color: "#1D6E8E",
              height: "sm",
              action: { type: "uri", label: "เปิดกระดานงานซ่อมบำรุง", uri: appUrl }
            }]
          : []),
        {
          type: "text",
          text: `ส่งจากระบบซ่อมบำรุง QCONBP${by ? ` โดย ${by}` : ""}`,
          size: "xxs",
          color: "#7E8993",
          align: "center"
        }
      ]
    }
  };

  return {
    type: "flex",
    altText: `รายงานงานซ่อมบำรุง ${thDateFull(date)} (${list.length} งาน · ${fmtH(manH)})`,
    contents: bubble
  };
}

function buildPmFlex({ todayStr, pmList, filters, by, appUrl }) {
  const f = filters || {};
  const q = String(f.q || "").trim().toLowerCase();
  const openAll = pmList.filter((r) => r.status !== "done");
  const highN = openAll.filter((r) => r.sev === "high").length;
  const overN = openAll.filter((r) => r.date && daysBetween(r.date, todayStr) > 7).length;

  const filtered = pmList
    .filter((r) => {
      if (f.status === "open") { if (r.status === "done") return false; }
      else if (f.status && r.status !== f.status) return false;
      if (f.line && r.line !== f.line) return false;
      if (q) {
        const hay = `${r.machine || ""} ${r.finding || ""} ${r.finder || ""} ${r.action || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    })
    .sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")));

  const items = filtered.slice(0, 12).map((r) => {
    const age = r.status !== "done" && r.date ? daysBetween(r.date, todayStr) : null;
    const isHigh = r.sev === "high";
    return {
      type: "box",
      layout: "vertical",
      backgroundColor: "#F3F5F6",
      cornerRadius: "8px",
      paddingAll: "10px",
      contents: [
        {
          type: "box",
          layout: "horizontal",
          contents: [
            { type: "text", text: `${r.machine || "—"} (${r.line || "-"})`, size: "sm", weight: "bold", color: "#171C20", flex: 1, wrap: true },
            { type: "text", text: PM_STATUS_MAP[r.status] || "ยังไม่แก้", size: "xxs", weight: "bold", color: isHigh ? "#BE3D2A" : "#A2711A", flex: 0 }
          ]
        },
        { type: "text", text: r.finding || "", size: "xs", color: "#4C575F", wrap: true, maxLines: 2, margin: "xs" },
        {
          type: "text",
          text: [
            r.date ? `ตรวจ ${thDateShort(r.date)}` : "",
            age !== null ? `ค้าง ${age} วัน` : "",
            r.finder ? `โดย ${r.finder}` : ""
          ].filter(Boolean).join(" · "),
          size: "xxs",
          color: age !== null && age > 7 ? "#BE3D2A" : "#7E8993",
          margin: "xs"
        }
      ]
    };
  });

  const bubble = {
    type: "bubble",
    size: "giga",
    header: {
      type: "box",
      layout: "vertical",
      backgroundColor: "#1D6E8E",
      paddingAll: "16px",
      contents: [
        { type: "text", text: "QCONBP PM INSPECTION", size: "xxs", weight: "bold", color: "#FFFFFF" },
        { type: "text", text: "รายงานผลตรวจ PM", size: "lg", weight: "bold", color: "#FFFFFF", margin: "xs" },
        { type: "text", text: `ข้อมูล ณ ${thDateShort(todayStr)}${f.line ? ` · ${f.line}` : ""}`, size: "xs", color: "#E2E7EA", margin: "xs" }
      ]
    },
    body: {
      type: "box",
      layout: "vertical",
      paddingAll: "14px",
      contents: [
        {
          type: "box",
          layout: "horizontal",
          backgroundColor: "#F3F5F6",
          cornerRadius: "10px",
          paddingTop: "10px",
          paddingBottom: "10px",
          contents: [
            statCell(openAll.length, "ยังไม่จบ"),
            statCell(highN, "แก้ด่วน", highN > 0 ? "#BE3D2A" : "#171C20"),
            statCell(overN, "ค้าง >7 วัน", overN > 0 ? "#BE3D2A" : "#171C20")
          ]
        },
        { type: "separator", margin: "md", color: "#E2E7EA" },
        {
          type: "box",
          layout: "vertical",
          spacing: "sm",
          margin: "md",
          contents: items.length ? items : [{ type: "text", text: "ไม่มีรายการตามเงื่อนไขที่เลือก", size: "xs", color: "#7E8993" }]
        }
      ]
    },
    footer: {
      type: "box",
      layout: "vertical",
      spacing: "sm",
      paddingAll: "12px",
      contents: [
        ...(appUrl
          ? [{
              type: "button",
              style: "primary",
              color: "#1D6E8E",
              height: "sm",
              action: { type: "uri", label: "เปิดดูรายการในระบบ", uri: appUrl }
            }]
          : []),
        {
          type: "text",
          text: `ส่งจากระบบซ่อมบำรุง QCONBP${by ? ` โดย ${by}` : ""}`,
          size: "xxs",
          color: "#7E8993",
          align: "center"
        }
      ]
    }
  };

  return {
    type: "flex",
    altText: `รายงานผลตรวจ PM ณ ${thDateShort(todayStr)} (ยังไม่จบ ${openAll.length} รายการ)`,
    contents: bubble
  };
}

/* ================= main handler ================= */
export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  let body;
  try {
    body = await parseBody(req);
  } catch {
    return res.status(400).json({ error: "ข้อมูล JSON ไม่ถูกต้อง" });
  }

  /* 1. รองรับ LINE Webhook อัตโนมัติ (ใช้ตอนเชิญบอทเข้ากลุ่มเพื่อดู Group ID) */
  if (Array.isArray(body.events)) {
    const channelToken = process.env.LINE_CHANNEL_ACCESS_TOKEN;
    for (const ev of body.events) {
      const src = ev.source || {};
      const targetId = src.groupId || src.roomId || src.userId;
      console.log("LINE_EVENT_SOURCE:", JSON.stringify({ type: ev.type, targetId, src, text: ev.message && ev.message.text }));
      const msgText = (ev.message && ev.message.text ? ev.message.text : "").trim().toLowerCase();
      if (targetId && channelToken && ev.replyToken && (ev.type === "join" || msgText === "id" || msgText === "groupid")) {
        await fetch("https://api.line.me/v2/bot/message/reply", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${channelToken}`
          },
          body: JSON.stringify({
            replyToken: ev.replyToken,
            messages: [{ type: "text", text: `LINE Target ID ของห้องนี้คือ:\n${targetId}` }]
          })
        }).catch(() => {});
      }
    }
    return res.status(200).json({ ok: true });
  }

  /* 2. การกดส่งรายงานจากหน้าเว็บ */
  if (API_KEY && body.key !== API_KEY) {
    return res.status(200).json({ error: "รหัสลับ (API Key) ไม่ถูกต้อง" });
  }

  const lineToken = process.env.LINE_CHANNEL_ACCESS_TOKEN;
  const lineTarget = process.env.LINE_TARGET_ID;
  if (!lineToken || !lineTarget) {
    return res.status(200).json({
      error: "ยังไม่ได้ตั้งค่า LINE_CHANNEL_ACCESS_TOKEN หรือ LINE_TARGET_ID บน Vercel"
    });
  }

  try {
    const sb = getSupabase();
    if (REQUIRE_AUTH) {
      const user = await resolveSession(sb, body.token);
      if (!user) return res.status(200).json({ error: "auth" });
    }

    const proto = req.headers["x-forwarded-proto"] || "https";
    const host = req.headers["x-forwarded-host"] || req.headers.host || "";
    const appUrl = host ? `${proto}://${host}` : "";

    const kind = body.kind === "pm" ? "pm" : "board";
    let flexMessage;

    if (kind === "pm") {
      const { data: pmRows, error } = await sb
        .from("qcbp_docs")
        .select("data")
        .eq("deleted", false)
        .like("path", "col:pmfinds/%");
      if (error) throw error;
      const pmList = (pmRows || []).map((r) => r.data || {});
      flexMessage = buildPmFlex({
        todayStr: body.date || new Date().toISOString().slice(0, 10),
        pmList,
        filters: body.filters,
        by: body.by,
        appUrl
      });
    } else {
      const date = String(body.date || new Date().toISOString().slice(0, 10));
      const mon = date.slice(0, 7);
      const [{ data: dayDoc }, { data: attDoc }] = await Promise.all([
        sb.from("qcbp_docs").select("data, deleted").eq("path", `days/${date}`).maybeSingle(),
        sb.from("qcbp_docs").select("data, deleted").eq("path", `att/${mon}`).maybeSingle()
      ]);
      const entries = dayDoc && !dayDoc.deleted && Array.isArray(dayDoc.data?.entries) ? dayDoc.data.entries : [];
      const attDay = attDoc && !attDoc.deleted && attDoc.data?.act ? attDoc.data.act[date] || {} : {};
      flexMessage = buildBoardFlex({
        date,
        entries,
        attDay,
        filters: body.filters,
        by: body.by,
        appUrl
      });
    }

    const targets = lineTarget.split(",").map((s) => s.trim()).filter(Boolean);
    for (const to of targets) {
      const lineRes = await fetch("https://api.line.me/v2/bot/message/push", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${lineToken}`
        },
        body: JSON.stringify({ to, messages: [flexMessage] })
      });
      if (!lineRes.ok) {
        const errText = await lineRes.text();
        throw new Error(`LINE API (${lineRes.status}): ${errText}`);
      }
    }

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error("line-send error:", err);
    return res.status(500).json({ error: err.message || "ส่งเข้า LINE ไม่สำเร็จ" });
  }
}
