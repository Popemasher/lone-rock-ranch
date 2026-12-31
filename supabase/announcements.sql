-- Announcements at the top of the dashboard. Run this in the Supabase SQL
-- Editor after schema.sql. It is safe to run again: it keeps existing
-- announcements.
--
-- This repository is public. Never put real announcements in this file.

create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(),
  message text not null check (btrim(message) <> '' and length(message) <= 500),
  -- The last day it is shown, at the ranch. Empty means until it is deleted.
  show_until date,
  -- Announcements stay if their writer's account is ever removed.
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  author_name text,
  created_at timestamptz not null default now()
);

alter table public.announcements enable row level security;

-- Admins can fill in only these columns, so nobody can post as someone else.
revoke all on public.announcements from anon, authenticated;
grant select, delete on public.announcements to authenticated;
grant insert (message, show_until) on public.announcements to authenticated;
grant update (message, show_until) on public.announcements to authenticated;

-- Members can't read each other's profiles, so keep the writer's name here.
create or replace function private.sign_announcement()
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

revoke all on function private.sign_announcement() from public;

drop trigger if exists sign_announcement on public.announcements;
create trigger sign_announcement
  before insert on public.announcements
  for each row execute procedure private.sign_announcement();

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

-- Members see an announcement until its last day has passed. Admins see all.
drop policy if exists "Approved members can view announcements" on public.announcements;
create policy "Approved members can view announcements"
  on public.announcements for select
  to authenticated
  using (
    private.is_admin()
    or (
      private.is_approved()
      and (
        show_until is null
        or show_until >= (now() at time zone 'America/Los_Angeles')::date
      )
    )
  );

drop policy if exists "Admins can add announcements" on public.announcements;
create policy "Admins can add announcements"
  on public.announcements for insert
  to authenticated
  with check (private.is_admin());

drop policy if exists "Admins can update announcements" on public.announcements;
create policy "Admins can update announcements"
  on public.announcements for update
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

drop policy if exists "Admins can delete announcements" on public.announcements;
create policy "Admins can delete announcements"
  on public.announcements for delete
  to authenticated
  using (private.is_admin());

-- Tell the site's data service about the new table right away.
notify pgrst, 'reload schema';
