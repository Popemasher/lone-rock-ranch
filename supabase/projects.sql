-- Ranch Projects page. Run this in the Supabase SQL Editor after
-- schema.sql. It is safe to run again: it keeps existing projects.
--
-- This repository is public. Never put real projects or names in this file.

create table if not exists public.projects (
  id uuid primary key default gen_random_uuid(),
  title text not null check (btrim(title) <> '' and length(title) <= 150),
  status text not null default 'proposed'
    check (status in ('ongoing', 'proposed', 'maintenance', 'completed')),
  timing text not null default '' check (length(timing) <= 150),
  details text not null default '' check (length(details) <= 5000),
  -- Set by the database when a project moves to Completed.
  completed_on date,
  -- Projects stay on the page if their writer's account is ever removed.
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  author_name text,
  created_at timestamptz not null default now()
);

alter table public.projects enable row level security;

-- Members can fill in only these columns, so nobody can post as someone else.
-- The database records the writer and the completion date itself.
revoke all on public.projects from anon, authenticated;
grant select, delete on public.projects to authenticated;
grant insert (title, status, timing, details) on public.projects to authenticated;
grant update (title, status, timing, details) on public.projects to authenticated;

-- Members can't read each other's profiles, so keep the writer's name here.
create or replace function private.sign_project()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  select coalesce(signature, nullif(btrim(full_name), '')) into new.author_name
  from public.profiles where id = new.created_by;
  return new;
end;
$$;

revoke all on function private.sign_project() from public;

drop trigger if exists sign_project on public.projects;
create trigger sign_project
  before insert on public.projects
  for each row execute procedure private.sign_project();

-- A project added straight to Completed gets no date, because it may have been
-- finished long ago.
create or replace function private.date_project()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.completed_on := case when new.status = 'completed'
    then (now() at time zone 'America/Los_Angeles')::date end;
  return new;
end;
$$;

revoke all on function private.date_project() from public;

drop trigger if exists date_project on public.projects;
create trigger date_project
  before update on public.projects
  for each row when (old.status is distinct from new.status)
  execute procedure private.date_project();

-- The same function as in directory.sql, so either file can be run first.
create or replace function private.is_approved()
returns boolean
language sql
stable
security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and status = 'approved'
  );
$$;

revoke all on function private.is_approved() from public;
grant execute on function private.is_approved() to authenticated;

drop policy if exists "Approved members can view projects" on public.projects;
create policy "Approved members can view projects"
  on public.projects for select
  to authenticated
  using (private.is_approved());

drop policy if exists "Approved members can add projects" on public.projects;
create policy "Approved members can add projects"
  on public.projects for insert
  to authenticated
  with check (private.is_approved() and created_by = auth.uid());

drop policy if exists "Writers and admins can update projects" on public.projects;
create policy "Writers and admins can update projects"
  on public.projects for update
  to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()))
  with check (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

drop policy if exists "Writers and admins can delete projects" on public.projects;
create policy "Writers and admins can delete projects"
  on public.projects for delete
  to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

-- Tell the site's data service about the new table right away.
notify pgrst, 'reload schema';
