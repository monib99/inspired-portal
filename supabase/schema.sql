-- =====================================================================
-- Inspired Foundation Portal: Supabase schema
-- Paste this whole file into Supabase > SQL Editor > New query > Run.
-- Safe to run once on a new, empty project.
-- Roles: president, vp, lead (department lead), zone (zone lead),
--        team (department team member), pending (signed up, not approved)
-- Departments: tarbiya, dawah, cultural, scouts, media, finance
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- 1. Zones
-- ---------------------------------------------------------------------
create table public.zones (
  key  text primary key,
  name text not null
);
insert into public.zones (key, name) values
  ('london',  'London zone'),
  ('oxford',  'Oxford zone'),
  ('north',   'North zone (Preston)'),
  ('south',   'Southampton zone');

-- ---------------------------------------------------------------------
-- 2. Profiles (one per signed-in person) and role helpers
-- ---------------------------------------------------------------------
create table public.profiles (
  id         uuid primary key references auth.users (id) on delete cascade,
  email      text,
  full_name  text,
  role       text not null default 'pending'
             check (role in ('pending','president','vp','lead','zone','team')),
  dept       text check (dept in ('tarbiya','dawah','cultural','scouts','media','finance')),
  zone       text references public.zones (key),
  created_at timestamptz not null default now(),
  constraint dept_needed check (role not in ('lead','team') or dept is not null),
  constraint zone_needed check (role <> 'zone' or zone is not null)
);

-- Create a profile automatically when someone signs up.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name)
  values (new.id, new.email, coalesce(new.raw_user_meta_data ->> 'full_name', split_part(new.email, '@', 1)));
  return new;
end $$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Helper functions. They run as the database owner so that policies
-- can look up the caller's role without recursion.
create or replace function public.app_role() returns text
language sql stable security definer set search_path = public as
$$ select role from public.profiles where id = auth.uid() $$;

create or replace function public.app_dept() returns text
language sql stable security definer set search_path = public as
$$ select dept from public.profiles where id = auth.uid() $$;

create or replace function public.app_zone() returns text
language sql stable security definer set search_path = public as
$$ select zone from public.profiles where id = auth.uid() $$;

create or replace function public.is_approved() returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role <> 'pending' from public.profiles where id = auth.uid()), false) $$;

create or replace function public.is_all() returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role in ('president','vp') from public.profiles where id = auth.uid()), false) $$;

create or replace function public.is_president() returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role = 'president' from public.profiles where id = auth.uid()), false) $$;

create or replace function public.is_dept_lead(d text) returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role = 'lead' and dept = d from public.profiles where id = auth.uid()), false) $$;

create or replace function public.is_dept_member(d text) returns boolean
language sql stable security definer set search_path = public as
$$ select coalesce((select role in ('lead','team') and dept = d from public.profiles where id = auth.uid()), false) $$;

alter table public.profiles enable row level security;
alter table public.zones    enable row level security;

-- Everyone approved can see names and roles (needed to assign tasks).
create policy profiles_read on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_approved());
-- Only the President changes roles.
create policy profiles_update on public.profiles for update to authenticated
  using (public.is_president()) with check (public.is_president());
create policy profiles_delete on public.profiles for delete to authenticated
  using (public.is_president());

create policy zones_read  on public.zones for select to authenticated using (public.is_approved());
create policy zones_write on public.zones for all    to authenticated
  using (public.is_all()) with check (public.is_all());

-- ---------------------------------------------------------------------
-- 3. Calendar events and their budgets
-- ---------------------------------------------------------------------
create table public.events (
  id          uuid primary key default gen_random_uuid(),
  title       text not null,
  dept        text not null check (dept in ('tarbiya','dawah','cultural','scouts','media','finance')),
  zone        text references public.zones (key),
  etype       text not null default 'regular' check (etype in ('main','tarbiya','regular')),
  event_date  date not null,
  start_time  time not null,
  end_time    time not null,
  location    text,
  created_by  uuid default auth.uid() references public.profiles (id),
  created_at  timestamptz not null default now(),
  constraint times_ok check (end_time > start_time)
);
create index events_date_idx on public.events (event_date);

create table public.event_budgets (
  event_id uuid primary key references public.events (id) on delete cascade,
  amount   numeric(10,2) not null check (amount >= 0)
);

alter table public.events        enable row level security;
alter table public.event_budgets enable row level security;

create policy events_read on public.events for select to authenticated using (public.is_approved());
create policy events_write on public.events for all to authenticated
  using (public.is_all() or public.is_dept_lead(dept) or (public.app_role() = 'zone' and zone = public.app_zone()))
  with check (public.is_all() or public.is_dept_lead(dept) or (public.app_role() = 'zone' and zone = public.app_zone()));

create policy budgets_read on public.event_budgets for select to authenticated using (
  public.is_all() or public.app_dept() = 'finance' or exists (
    select 1 from public.events e where e.id = event_id and
      (public.is_dept_lead(e.dept) or (public.app_role() = 'zone' and e.zone = public.app_zone()))));
create policy budgets_write on public.event_budgets for all to authenticated
  using (public.is_all() or exists (
    select 1 from public.events e where e.id = event_id and
      (public.is_dept_lead(e.dept) or (public.app_role() = 'zone' and e.zone = public.app_zone()))))
  with check (public.is_all() or exists (
    select 1 from public.events e where e.id = event_id and
      (public.is_dept_lead(e.dept) or (public.app_role() = 'zone' and e.zone = public.app_zone()))));

-- ---------------------------------------------------------------------
-- 4. Tasks
-- ---------------------------------------------------------------------
create table public.tasks (
  id         uuid primary key default gen_random_uuid(),
  title      text not null,
  dept       text not null check (dept in ('tarbiya','dawah','cultural','scouts','media','finance')),
  zone       text references public.zones (key),
  assignee   uuid not null references public.profiles (id),
  due        date not null,
  done       boolean not null default false,
  created_by uuid default auth.uid() references public.profiles (id),
  created_at timestamptz not null default now()
);
create index tasks_assignee_idx on public.tasks (assignee);
create index tasks_due_idx on public.tasks (due) where not done;

alter table public.tasks enable row level security;

create policy tasks_read on public.tasks for select to authenticated using (
  public.is_all() or public.is_dept_lead(dept) or assignee = auth.uid()
  or (public.app_role() = 'zone' and zone = public.app_zone()));
create policy tasks_insert on public.tasks for insert to authenticated with check (
  public.is_all() or public.is_dept_lead(dept)
  or (public.app_role() = 'zone' and zone = public.app_zone()));
create policy tasks_update on public.tasks for update to authenticated
  using (public.is_all() or public.is_dept_lead(dept) or assignee = auth.uid()
         or (public.app_role() = 'zone' and zone = public.app_zone()))
  with check (public.is_all() or public.is_dept_lead(dept) or assignee = auth.uid()
         or (public.app_role() = 'zone' and zone = public.app_zone()));
create policy tasks_delete on public.tasks for delete to authenticated using (
  public.is_all() or public.is_dept_lead(dept)
  or (public.app_role() = 'zone' and zone = public.app_zone()));

-- An assignee who is not a manager may only tick or untick "done".
create or replace function public.tasks_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not (public.is_all() or public.is_dept_lead(old.dept)
          or (public.app_role() = 'zone' and old.zone = public.app_zone())) then
    if (new.title, new.dept, new.zone, new.assignee, new.due)
       is distinct from (old.title, old.dept, old.zone, old.assignee, old.due) then
      raise exception 'You can only mark your own tasks as done.';
    end if;
  end if;
  return new;
end $$;
create trigger tasks_guard_trg before update on public.tasks
  for each row execute function public.tasks_guard();

-- Tasks due within 3 days or overdue. Respects the caller's permissions.
create view public.v_task_reminders with (security_invoker = true) as
  select id, title, dept, assignee, due, (due < current_date) as overdue
  from public.tasks where not done and due <= current_date + 3;

-- ---------------------------------------------------------------------
-- 5. Tarbiya: people, studies, attendance, private notes
-- ---------------------------------------------------------------------
create table public.people (
  id         uuid primary key default gen_random_uuid(),
  full_name  text not null,
  ptype      text not null default 'full' check (ptype in ('full','volunteer','member')),
  circle     text not null default 'none' check (circle in ('brothers','sisters','none')),
  zone       text references public.zones (key),
  joined     date,
  contact    text,
  created_at timestamptz not null default now()
);

create table public.person_notes (
  person_id        uuid primary key references public.people (id) on delete cascade,
  responsibilities text,
  character        text,
  updated_at       timestamptz not null default now()
);

create table public.studies (
  id        uuid primary key default gen_random_uuid(),
  title     text not null,
  for_type  text not null default 'all' check (for_type in ('all','full','volunteer','member')),
  due       date,
  created_at timestamptz not null default now()
);

create table public.study_progress (
  person_id uuid not null references public.people (id) on delete cascade,
  study_id  uuid not null references public.studies (id) on delete cascade,
  status    text not null default 'todo' check (status in ('todo','doing','done')),
  primary key (person_id, study_id)
);

create table public.attendance_sessions (
  id         uuid primary key default gen_random_uuid(),
  session_date date not null,
  kind       text not null check (kind in ('circle_b','circle_s','class','activity')),
  title      text,
  present    uuid[] not null default '{}',
  created_by uuid default auth.uid() references public.profiles (id),
  created_at timestamptz not null default now()
);

alter table public.people              enable row level security;
alter table public.person_notes        enable row level security;
alter table public.studies             enable row level security;
alter table public.study_progress      enable row level security;
alter table public.attendance_sessions enable row level security;

-- Tarbiya team and leadership read; Finance reads names only (for membership fees).
create policy people_read on public.people for select to authenticated using (
  public.is_all() or public.app_dept() in ('tarbiya','finance'));
create policy people_write on public.people for all to authenticated
  using (public.is_all() or public.is_dept_lead('tarbiya'))
  with check (public.is_all() or public.is_dept_lead('tarbiya'));

-- Character notes: President, Vice President and Tarbiya lead only.
create policy notes_all on public.person_notes for all to authenticated
  using (public.is_all() or public.is_dept_lead('tarbiya'))
  with check (public.is_all() or public.is_dept_lead('tarbiya'));

create policy studies_read on public.studies for select to authenticated using (
  public.is_all() or public.app_dept() = 'tarbiya');
create policy studies_write on public.studies for all to authenticated
  using (public.is_all() or public.is_dept_lead('tarbiya'))
  with check (public.is_all() or public.is_dept_lead('tarbiya'));

create policy progress_read on public.study_progress for select to authenticated using (
  public.is_all() or public.app_dept() = 'tarbiya');
create policy progress_write on public.study_progress for all to authenticated
  using (public.is_all() or public.is_dept_lead('tarbiya'))
  with check (public.is_all() or public.is_dept_lead('tarbiya'));

create policy attendance_read on public.attendance_sessions for select to authenticated using (
  public.is_all() or public.app_dept() = 'tarbiya');
create policy attendance_write on public.attendance_sessions for all to authenticated
  using (public.is_all() or public.is_dept_lead('tarbiya'))
  with check (public.is_all() or public.is_dept_lead('tarbiya'));

-- ---------------------------------------------------------------------
-- 6. Records: one flexible table for the other departments
--    kind examples: dsess (Dawah activity), dpayer, dreg (weekly register),
--    plan (event plan with checklists), clib, cram, cclip, cwed, cclass,
--    schild (children), satt, mweb, fled (ledger), ffee, fbud, fspon, fsup,
--    fasset, fidea
-- ---------------------------------------------------------------------
create table public.records (
  id         uuid primary key default gen_random_uuid(),
  kind       text not null,
  dept       text not null check (dept in ('tarbiya','dawah','cultural','scouts','media','finance')),
  restricted boolean not null default false,
  data       jsonb not null default '{}'::jsonb,
  created_by uuid default auth.uid() references public.profiles (id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index records_kind_idx on public.records (kind);
create index records_dept_idx on public.records (dept);

-- Children's records and sponsor details are lead-only; set automatically.
create or replace function public.records_prepare() returns trigger
language plpgsql as $$
begin
  new.restricted := new.kind in ('schild','fspon','fsup');
  new.updated_at := now();
  return new;
end $$;
create trigger records_prepare_trg before insert or update on public.records
  for each row execute function public.records_prepare();

alter table public.records enable row level security;

create policy records_read on public.records for select to authenticated using (
  public.is_approved()
  and (
        public.is_all()
     or kind = 'plan'                                             -- event plans are shared (Media archive)
     or dept = public.app_dept()
     or (public.app_dept() = 'finance' and kind in ('dsess','dpayer','dreg'))  -- Finance sees session income
     or (kind = 'fasset' and public.app_dept() in ('media','finance'))         -- shared equipment list
  )
  and (not restricted or public.is_all() or (dept = public.app_dept() and public.app_role() = 'lead'))
);

create policy records_insert on public.records for insert to authenticated with check (
  public.is_all()
  or (dept = public.app_dept() and public.app_role() in ('lead','team')
      and (kind not in ('schild','fspon','fsup') or public.app_role() = 'lead'))
);
create policy records_update on public.records for update to authenticated
  using (public.is_all()
    or (dept = public.app_dept() and public.app_role() in ('lead','team')
        and (not restricted or public.app_role() = 'lead')))
  with check (public.is_all()
    or (dept = public.app_dept() and public.app_role() in ('lead','team')
        and (kind not in ('schild','fspon','fsup') or public.app_role() = 'lead')));
create policy records_delete on public.records for delete to authenticated using (
  public.is_all()
  or (dept = public.app_dept() and public.app_role() in ('lead','team')
      and (not restricted or public.app_role() = 'lead')));

-- ---------------------------------------------------------------------
-- 7. Terms of reference and settings
-- ---------------------------------------------------------------------
create table public.tor (
  dept        text primary key check (dept in ('tarbiya','dawah','cultural','scouts','media','finance','zones')),
  vision      text,
  scope       text,
  roles       text,
  targets     text,
  reporting   text,
  reviewed_on date,
  updated_by  uuid references public.profiles (id)
);
alter table public.tor enable row level security;
create policy tor_read on public.tor for select to authenticated using (public.is_approved());
create policy tor_write on public.tor for all to authenticated
  using (public.is_all() or public.is_dept_lead(dept))
  with check (public.is_all() or public.is_dept_lead(dept));

create table public.settings (
  id           int primary key default 1 check (id = 1),
  member_fee   numeric(8,2) not null default 10,
  alert_months int not null default 2,
  alert_weeks  int not null default 2
);
insert into public.settings (id) values (1);
alter table public.settings enable row level security;
create policy settings_read on public.settings for select to authenticated using (public.is_approved());
create policy settings_write on public.settings for update to authenticated
  using (public.is_all() or public.is_dept_lead('finance'))
  with check (public.is_all() or public.is_dept_lead('finance'));

-- ---------------------------------------------------------------------
-- 8. Photos and videos (files live in Storage; this table tracks consent)
-- ---------------------------------------------------------------------
create table public.media_files (
  id              uuid primary key default gen_random_uuid(),
  record_id       uuid references public.records (id) on delete cascade,   -- the event plan
  path            text not null,                                          -- path in the event-media bucket
  consent_publish boolean not null default false,                         -- OK to put on the public website
  uploaded_by     uuid default auth.uid() references public.profiles (id),
  created_at      timestamptz not null default now()
);
alter table public.media_files enable row level security;
create policy media_read on public.media_files for select to authenticated using (public.is_approved());
create policy media_write on public.media_files for all to authenticated
  using (public.is_all() or public.app_role() in ('lead','zone'))
  with check (public.is_all() or public.app_role() in ('lead','zone'));

insert into storage.buckets (id, name, public) values ('event-media', 'event-media', false)
  on conflict (id) do nothing;

create policy "event media read" on storage.objects for select to authenticated
  using (bucket_id = 'event-media' and public.is_approved());
create policy "event media upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'event-media' and (public.is_all() or public.app_role() in ('lead','zone')));
create policy "event media delete" on storage.objects for delete to authenticated
  using (bucket_id = 'event-media' and (public.is_all() or owner = auth.uid()));

-- ---------------------------------------------------------------------
-- 9. Activity log (who changed what). Visible to President and VP only.
-- ---------------------------------------------------------------------
create table public.audit_log (
  id         bigint generated always as identity primary key,
  at         timestamptz not null default now(),
  actor      uuid,
  table_name text not null,
  op         text not null,
  row_id     text
);
alter table public.audit_log enable row level security;
create policy audit_read on public.audit_log for select to authenticated using (public.is_all());

create or replace function public.audit() returns trigger
language plpgsql security definer set search_path = public as $$
declare j jsonb; rid text;
begin
  if tg_op = 'DELETE' then j := to_jsonb(old); else j := to_jsonb(new); end if;
  rid := coalesce(j ->> 'id', j ->> 'person_id');
  insert into public.audit_log (actor, table_name, op, row_id) values (auth.uid(), tg_table_name, tg_op, rid);
  if tg_op = 'DELETE' then return old; end if;
  return new;
end $$;

create trigger audit_events   after insert or update or delete on public.events   for each row execute function public.audit();
create trigger audit_tasks    after insert or update or delete on public.tasks    for each row execute function public.audit();
create trigger audit_people   after insert or update or delete on public.people   for each row execute function public.audit();
create trigger audit_notes    after insert or update or delete on public.person_notes for each row execute function public.audit();
create trigger audit_records  after insert or update or delete on public.records  for each row execute function public.audit();
create trigger audit_profiles after update or delete on public.profiles           for each row execute function public.audit();
create trigger audit_tor      after insert or update or delete on public.tor      for each row execute function public.audit();

-- ---------------------------------------------------------------------
-- 10. Nothing is open to anonymous (signed-out) visitors
-- ---------------------------------------------------------------------
revoke all on all tables in schema public from anon;
revoke all on all functions in schema public from anon;

-- =====================================================================
-- AFTER RUNNING: sign up in the app with your own email, then run this
-- ONE line (change the email) to make yourself President:
--
--   update public.profiles set role = 'president' where email = 'YOUR-EMAIL-HERE';
-- =====================================================================

-- =====================================================================
-- Added 28 Dec 2026: helper functions, activity approval, photo uploads.
-- (Already applied to the live project as migrations.)
-- =====================================================================
-- claim_president(), president_exists(), records_media_plan_update policy: see migrations
-- "claim_president_and_media_plan_policy" and "president_exists_helper".
-- events.status / decided_by / decided_at / decline_note, triggers events_approval and
-- event_budget_approval, media_files and storage policies: see migration
-- "activity_approval_and_photo_uploads".

-- Migration "superadmin_role": adds the role 'superadmin' above the President.
-- is_all() and is_president() now include it, is_superadmin() is new, and the
-- guard_top_roles trigger on profiles lets only the Super admin give, change or
-- remove the President or Super admin role.

-- Migration "president_invite_link": table invites (no direct access) and the
-- functions create_president_invite(), current_president_invite(),
-- cancel_president_invite() (Super admin only) and redeem_invite(token), which
-- makes a newly signed-up person President once, without approval.
