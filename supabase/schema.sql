-- סידור עבודה פדושקה – הגדרת Supabase
-- Run once in Supabase → SQL Editor → New query → paste everything → Run. Safe to run again (updates the functions).
--
-- Design
--  * All tables live in a private schema "coffee" that the public API does not expose, with row level security on
--    and no policies. Nothing can read or write them directly with the anon key.
--  * The app talks to Supabase only through the cs_* functions below (security definer). Each one checks who is calling:
--      - manager: a Supabase Auth user listed in coffee.managers (logs in with email + password)
--      - employee: name + PIN; cs_emp_login returns a session token; the PIN is stored as a bcrypt hash
--  * The whole schedule is one JSON document (the same format as schedule.json / "ייצוא JSON"),
--    with a revision number so two devices never overwrite each other silently.
--  * Employees receive a filtered copy (cs_emp_state): published weeks only, chosen positions only,
--    no internal notes, phones or hidden positions.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists coffee;
revoke all on schema coffee from public, anon, authenticated;

create table if not exists coffee.schedule (
  id int primary key default 1 check (id = 1),
  data jsonb,
  rev int not null default 0,
  updated_at timestamptz not null default now()
);
insert into coffee.schedule (id) values (1) on conflict do nothing;

create table if not exists coffee.backups (day date primary key, data jsonb not null);          -- one snapshot per day
create table if not exists coffee.managers (user_id uuid primary key references auth.users (id) on delete cascade);
create table if not exists coffee.pins (emp_id text primary key, pin_hash text not null);
create table if not exists coffee.emp_sessions (token_hash text primary key, emp_id text not null, exp timestamptz not null);
create table if not exists coffee.login_fails (id bigserial primary key, emp_id text not null, at timestamptz not null default now());
create index if not exists login_fails_emp_at on coffee.login_fails (emp_id, at);

alter table coffee.schedule enable row level security;
alter table coffee.backups enable row level security;
alter table coffee.managers enable row level security;
alter table coffee.pins enable row level security;
alter table coffee.emp_sessions enable row level security;
alter table coffee.login_fails enable row level security;
revoke all on all tables in schema coffee from public, anon, authenticated;

/* ---------- internal helpers (not callable from the API) ---------- */

create or replace function coffee.is_manager() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from coffee.managers where user_id = auth.uid());
$$;

create or replace function coffee.require_manager() returns void
language plpgsql stable security definer set search_path = '' as $$
begin
  if not coffee.is_manager() then
    raise exception 'למנהל בלבד' using errcode = '42501';
  end if;
end $$;

create or replace function coffee.pin_set() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(emp_id order by emp_id), '[]'::jsonb) from coffee.pins;
$$;

-- the employee behind a session token, or null (expired, deactivated, or PIN removed)
create or replace function coffee.emp_of(p_token text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select e
  from coffee.emp_sessions s
  join coffee.pins p on p.emp_id = s.emp_id
  cross join coffee.schedule sc
  cross join lateral jsonb_array_elements(coalesce(sc.data -> 'emps', '[]'::jsonb)) e
  where s.token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
    and s.exp > now()
    and e ->> 'id' = s.emp_id
    and coalesce((e ->> 'active')::boolean, false)
  limit 1;
$$;

-- what one employee may see (same rules as forEmployee in server.js)
create or replace function coffee.for_employee(d jsonb, p_emp text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  st jsonb;
  pub_weeks date[];
  not_hidden text[];
  staff_depts text[];
  v_notes boolean; v_hours boolean; v_others boolean; v_daynotes boolean;
  v_asg jsonb; v_daynotes_out jsonb;
begin
  if d is null then return null; end if;
  st := coalesce(d -> 'staff', jsonb_build_object(
          'depts', (select coalesce(jsonb_agg(x -> 'id'), '[]'::jsonb) from jsonb_array_elements(coalesce(d -> 'depts', '[]'::jsonb)) x),
          'dayNotes', true, 'notes', true, 'hours', true, 'others', true));
  v_notes := coalesce((st ->> 'notes')::boolean, false);
  v_hours := coalesce((st ->> 'hours')::boolean, false);
  v_others := coalesce((st ->> 'others')::boolean, false);
  v_daynotes := coalesce((st ->> 'dayNotes')::boolean, false);

  select coalesce(array_agg(k::date), '{}') into pub_weeks
    from jsonb_each(coalesce(d -> 'pub', '{}'::jsonb)) as p(k, v)
    where k ~ '^\d{4}-\d{2}-\d{2}$' and v not in ('false'::jsonb, 'null'::jsonb);

  select coalesce(array_agg(x ->> 'id'), '{}') into not_hidden
    from jsonb_array_elements(coalesce(d -> 'depts', '[]'::jsonb)) x
    where not coalesce((x ->> 'hidden')::boolean, false);

  select coalesce(array_agg(t), '{}') into staff_depts
    from jsonb_array_elements_text(coalesce(st -> 'depts', '[]'::jsonb)) t
    where t = any (not_hidden);

  select coalesce(jsonb_agg(
           a || jsonb_build_object('inote', '')
             || case when not v_notes and not own then jsonb_build_object('note', '') else '{}'::jsonb end
             || case when not v_hours and not own then jsonb_build_object('end', '', 'toClose', false) else '{}'::jsonb end
         ), '[]'::jsonb)
    into v_asg
    from (
      select a, (a ->> 'empId') is not distinct from p_emp as own
      from jsonb_array_elements(coalesce(d -> 'asg', '[]'::jsonb)) a
      where (a ->> 'date') ~ '^\d{4}-\d{2}-\d{2}$'
        and exists (select 1 from unnest(pub_weeks) w where (a ->> 'date')::date between w and w + 6)
        and (a ->> 'deptId') = any (not_hidden)
        and ((a ->> 'empId') is not distinct from p_emp or (v_others and (a ->> 'deptId') = any (staff_depts)))
    ) q;

  if v_daynotes then
    select coalesce(jsonb_object_agg(k, v), '{}'::jsonb) into v_daynotes_out
      from jsonb_each(coalesce(d -> 'dayNotes', '{}'::jsonb)) as n(k, v)
      where k ~ '^\d{4}-\d{2}-\d{2}$'
        and exists (select 1 from unnest(pub_weeks) w where k::date between w and w + 6);
  else
    v_daynotes_out := '{}'::jsonb;
  end if;

  return jsonb_build_object(
    'v', d -> 'v',
    'settings', d -> 'settings',
    'pub', coalesce(d -> 'pub', '{}'::jsonb),
    'staff', st || jsonb_build_object('depts', to_jsonb(staff_depts)),
    'share', jsonb_build_object('depts', '[]'::jsonb, 'days', '[0,1,2,3,4,5]'::jsonb, 'dayNotes', false, 'notes', false, 'hours', false),
    'depts', (select coalesce(jsonb_agg(x || jsonb_build_object('minPerDay', 0)), '[]'::jsonb)
                from jsonb_array_elements(coalesce(d -> 'depts', '[]'::jsonb)) x where (x ->> 'id') = any (not_hidden)),
    'emps', (select coalesce(jsonb_agg(jsonb_build_object('id', e -> 'id', 'name', e -> 'name', 'phone', '', 'deptIds', '[]'::jsonb, 'active', e -> 'active')), '[]'::jsonb)
               from jsonb_array_elements(coalesce(d -> 'emps', '[]'::jsonb)) e),
    'asg', v_asg,
    'dayNotes', v_daynotes_out,
    'dayNotesInt', '{}'::jsonb
  );
end $$;

/* ---------- API: anyone (login screen) ---------- */

-- business name, logo and the employees who can log in (have a PIN)
create or replace function public.cs_info() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'businessName', coalesce(sc.data -> 'settings' ->> 'businessName', ''),
    'logo', coalesce(sc.data -> 'settings' ->> 'logo', ''),
    'employees', coalesce((
      select jsonb_agg(jsonb_build_object('id', e ->> 'id', 'name', e ->> 'name') order by e ->> 'name')
      from jsonb_array_elements(coalesce(sc.data -> 'emps', '[]'::jsonb)) e
      where coalesce((e ->> 'active')::boolean, false) and exists (select 1 from coffee.pins p where p.emp_id = e ->> 'id')
    ), '[]'::jsonb))
  from coffee.schedule sc where sc.id = 1;
$$;

/* ---------- API: manager (Supabase Auth user listed in coffee.managers) ---------- */

create or replace function public.cs_mgr_rev() returns int
language plpgsql stable security definer set search_path = '' as $$
begin
  perform coffee.require_manager();
  return (select rev from coffee.schedule where id = 1);
end $$;

create or replace function public.cs_mgr_state() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  perform coffee.require_manager();
  return (select jsonb_build_object('rev', rev, 'data', data, 'pinSet', coffee.pin_set()) from coffee.schedule where id = 1);
end $$;

-- save the whole schedule; base_rev must match, otherwise returns the current state with conflict = true
create or replace function public.cs_save(base_rev int, new_data jsonb) returns jsonb
language plpgsql volatile security definer set search_path = '' as $$
declare cur int; ids text[];
begin
  perform coffee.require_manager();
  if new_data is null or jsonb_typeof(new_data) is distinct from 'object' or (new_data -> 'v') is distinct from '1'::jsonb
     or jsonb_typeof(new_data -> 'depts') is distinct from 'array' or jsonb_typeof(new_data -> 'emps') is distinct from 'array'
     or jsonb_typeof(new_data -> 'asg') is distinct from 'array' or jsonb_typeof(new_data -> 'settings') is distinct from 'object' then
    return jsonb_build_object('error', 'מבנה נתונים לא תקין', 'status', 400);
  end if;
  if pg_column_size(new_data) > 5 * 1024 * 1024 then
    return jsonb_build_object('error', 'הנתונים גדולים מדי', 'status', 413);
  end if;
  select rev into cur from coffee.schedule where id = 1 for update;
  if cur <> base_rev then
    return (select jsonb_build_object('conflict', true, 'rev', rev, 'data', data, 'pinSet', coffee.pin_set()) from coffee.schedule where id = 1);
  end if;
  new_data := new_data - 'exportedAt';
  update coffee.schedule set data = new_data, rev = rev + 1, updated_at = now() where id = 1;
  insert into coffee.backups (day, data) values (current_date, new_data) on conflict (day) do nothing;
  -- forget PINs and sessions of employees that were deleted
  select coalesce(array_agg(e ->> 'id'), '{}') into ids from jsonb_array_elements(new_data -> 'emps') e;
  delete from coffee.pins where not (emp_id = any (ids));
  delete from coffee.emp_sessions where not (emp_id = any (ids));
  return jsonb_build_object('rev', cur + 1);
end $$;

-- set an employee's PIN (4–8 digits); an empty PIN removes access and logs that employee out
create or replace function public.cs_set_pin(emp text, pin text) returns jsonb
language plpgsql volatile security definer set search_path = '' as $$
begin
  perform coffee.require_manager();
  if coalesce(emp, '') = '' then return jsonb_build_object('error', 'חסר עובד', 'status', 400); end if;
  if coalesce(pin, '') = '' then
    delete from coffee.pins where emp_id = emp;
    delete from coffee.emp_sessions where emp_id = emp;
  elsif pin !~ '^\d{4,8}$' then
    return jsonb_build_object('error', 'קוד של 4–8 ספרות', 'status', 400);
  else
    insert into coffee.pins (emp_id, pin_hash) values (emp, extensions.crypt(pin, extensions.gen_salt('bf', 8)))
      on conflict (emp_id) do update set pin_hash = excluded.pin_hash;
  end if;
  return jsonb_build_object('pinSet', coffee.pin_set());
end $$;

/* ---------- API: employees (name + PIN) ---------- */

create or replace function public.cs_emp_login(emp text, pin text) returns jsonb
language plpgsql volatile security definer set search_path = '' as $$
declare h text; e jsonb; tok text;
begin
  delete from coffee.login_fails where at < now() - interval '1 day';
  delete from coffee.emp_sessions where exp < now();
  if (select count(*) from coffee.login_fails where emp_id = coalesce(emp, '') and at > now() - interval '15 minutes') >= 8 then
    return jsonb_build_object('error', 'יותר מדי ניסיונות. נסו שוב בעוד רבע שעה', 'status', 429);
  end if;
  select p.pin_hash into h from coffee.pins p where p.emp_id = emp;
  select x into e from coffee.schedule sc, jsonb_array_elements(coalesce(sc.data -> 'emps', '[]'::jsonb)) x
    where sc.id = 1 and x ->> 'id' = emp and coalesce((x ->> 'active')::boolean, false);
  if h is null or e is null or extensions.crypt(coalesce(pin, ''), h) <> h then
    insert into coffee.login_fails (emp_id) values (coalesce(emp, ''));
    return jsonb_build_object('error', 'קוד שגוי', 'status', 401);
  end if;
  delete from coffee.login_fails where emp_id = emp;
  tok := encode(extensions.gen_random_bytes(32), 'hex');
  insert into coffee.emp_sessions (token_hash, emp_id, exp)
    values (encode(extensions.digest(tok, 'sha256'), 'hex'), emp, now() + interval '30 days');
  return jsonb_build_object('token', tok, 'user', jsonb_build_object('role', 'emp', 'empId', emp, 'name', e ->> 'name'));
end $$;

create or replace function public.cs_emp_whoami(token text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select case when e is null then null else jsonb_build_object('role', 'emp', 'empId', e ->> 'id', 'name', e ->> 'name') end
  from (select coffee.emp_of(token) e) q;
$$;

create or replace function public.cs_emp_rev(token text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if coffee.emp_of(token) is null then return jsonb_build_object('error', 'נדרשת התחברות', 'status', 401); end if;
  return (select jsonb_build_object('rev', rev) from coffee.schedule where id = 1);
end $$;

create or replace function public.cs_emp_state(token text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare e jsonb;
begin
  e := coffee.emp_of(token);
  if e is null then return jsonb_build_object('error', 'נדרשת התחברות', 'status', 401); end if;
  return (select jsonb_build_object('rev', rev, 'data', coffee.for_employee(data, e ->> 'id')) from coffee.schedule where id = 1);
end $$;

create or replace function public.cs_emp_logout(token text) returns void
language sql volatile security definer set search_path = '' as $$
  delete from coffee.emp_sessions where token_hash = encode(extensions.digest(coalesce(token, ''), 'sha256'), 'hex');
$$;

/* ---------- permissions: only the cs_* API functions are callable ---------- */
revoke all on all functions in schema coffee from public, anon, authenticated;
revoke all on function public.cs_info(), public.cs_mgr_rev(), public.cs_mgr_state(), public.cs_save(int, jsonb),
  public.cs_set_pin(text, text), public.cs_emp_login(text, text), public.cs_emp_whoami(text), public.cs_emp_rev(text),
  public.cs_emp_state(text), public.cs_emp_logout(text) from public;
grant execute on function public.cs_info(), public.cs_emp_login(text, text), public.cs_emp_whoami(text),
  public.cs_emp_rev(text), public.cs_emp_state(text), public.cs_emp_logout(text) to anon, authenticated;
grant execute on function public.cs_mgr_rev(), public.cs_mgr_state(), public.cs_save(int, jsonb), public.cs_set_pin(text, text) to authenticated;
