-- =====================================================================
-- QCONBP Maintenance Dashboard — Supabase Postgres Schema
-- วิธีใช้: เปิด Supabase Dashboard -> SQL Editor -> New query -> วางโค้ดนี้แล้วกด Run
-- =====================================================================

-- 1. ลำดับเวอร์ชันแบบเพิ่มขึ้นเรื่อยๆ เพื่อใช้ตรวจจับการเปลี่ยนแปลง (poll) และกันเขียนทับ (ifVersion)
create sequence if not exists public.qcbp_ver_seq start 1;

-- 2. ตารางเก็บเอกสารและคอลเลกชันทั้งหมด (days, att, config, pmfinds, wsjobs, staff ฯลฯ)
create table if not exists public.qcbp_docs (
  path text primary key,
  data jsonb,
  version bigint not null,
  deleted boolean not null default false,
  updated_at timestamptz not null default now()
);

create index if not exists idx_qcbp_docs_version on public.qcbp_docs (version);
create index if not exists idx_qcbp_docs_path_prefix on public.qcbp_docs (path text_pattern_ops);

-- 3. ตารางบัญชีผู้ใช้ (ระบบล็อกอินในตัวแอป)
create table if not exists public.qcbp_users (
  username text primary key,
  name text not null default '',
  role text not null default 'user' check (role in ('admin', 'user')),
  pin_hash text not null,
  active boolean not null default true,
  failed_attempts integer not null default 0,
  locked_until timestamptz,
  last_login timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 4. ตารางเซสชันการเข้าสู่ระบบ (เก็บเฉพาะค่าแฮชของ Token เพื่อความปลอดภัย)
create table if not exists public.qcbp_sessions (
  token_hash text primary key,
  username text not null references public.qcbp_users(username) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_qcbp_sessions_username on public.qcbp_sessions (username);
create index if not exists idx_qcbp_sessions_expires on public.qcbp_sessions (expires_at);

-- 5. เปิด Row Level Security (RLS) แต่ไม่สร้าง Policy สำหรับ anon/authenticated
-- เพื่อให้มีเฉพาะหลังบ้าน (Vercel api/store.js ที่ใช้ service_role key) เท่านั้นที่เข้าถึงตารางได้
alter table public.qcbp_docs enable row level security;
alter table public.qcbp_users enable row level security;
alter table public.qcbp_sessions enable row level security;

-- 6. ฟังก์ชันบันทึกเอกสารแบบ Atomic รองรับ optimistic locking (ifVersion)
create or replace function public.qcbp_set_doc(
  p_path text,
  p_data jsonb,
  p_if_version bigint default null,
  p_deleted boolean default false
)
returns table(ok boolean, version bigint)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_cur_ver bigint;
  v_cur_del boolean;
  v_eff_ver bigint;
  v_next bigint;
begin
  if p_if_version is not null then
    select d.version, d.deleted
      into v_cur_ver, v_cur_del
      from public.qcbp_docs d
     where d.path = p_path
       for update;

    if not found or v_cur_del then
      v_eff_ver := 0;
    else
      v_eff_ver := v_cur_ver;
    end if;

    if v_eff_ver <> p_if_version then
      return query select false, v_eff_ver;
      return;
    end if;
  end if;

  v_next := nextval('public.qcbp_ver_seq');

  insert into public.qcbp_docs (path, data, version, deleted, updated_at)
  values (p_path, p_data, v_next, p_deleted, now())
  on conflict (path) do update
    set data = excluded.data,
        version = excluded.version,
        deleted = excluded.deleted,
        updated_at = excluded.updated_at;

  return query select true, v_next;
end;
$$;

-- ป้องกันไม่ให้ anon หรือ authenticated เรียกฟังก์ชันนี้จากฝั่งเบราว์เซอร์โดยตรง
revoke all on function public.qcbp_set_doc(text, jsonb, bigint, boolean) from public, anon, authenticated;
grant execute on function public.qcbp_set_doc(text, jsonb, bigint, boolean) to service_role;
