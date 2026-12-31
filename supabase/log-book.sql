-- Family Register / Log Book. Run this in the Supabase SQL Editor after
-- schema.sql. It is safe to run again: it keeps existing entries.
--
-- This repository is public. Never put real visits or names in this file.

create table if not exists public.visits (
  id uuid primary key default gen_random_uuid(),
  first_day date not null check (first_day >= '1900-01-01'),
  last_day date not null,
  visitors text not null check (btrim(visitors) <> '' and length(visitors) <= 500),
  story text not null check (btrim(story) <> '' and length(story) <= 10000),
  -- Entries stay in the log book if their writer's account is ever removed.
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  author_name text,
  created_at timestamptz not null default now(),
  check (last_day >= first_day)
);

alter table public.visits enable row level security;

-- Members can fill in only these columns, so nobody can sign an entry as
-- someone else. The database records the writer itself.
revoke all on public.visits from anon, authenticated;
grant select, delete on public.visits to authenticated;
grant insert (first_day, last_day, visitors, story) on public.visits to authenticated;
grant update (first_day, last_day, visitors, story) on public.visits to authenticated;

-- Members can't read each other's profiles, so keep the writer's name here.
create or replace function private.sign_visit()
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

revoke all on function private.sign_visit() from public;

drop trigger if exists sign_visit on public.visits;
create trigger sign_visit
  before insert on public.visits
  for each row execute procedure private.sign_visit();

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

drop policy if exists "Approved members can view visits" on public.visits;
create policy "Approved members can view visits"
  on public.visits for select
  to authenticated
  using (private.is_approved());

drop policy if exists "Approved members can add visits" on public.visits;
create policy "Approved members can add visits"
  on public.visits for insert
  to authenticated
  with check (private.is_approved() and created_by = auth.uid());

drop policy if exists "Writers and admins can update visits" on public.visits;
create policy "Writers and admins can update visits"
  on public.visits for update
  to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()))
  with check (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

drop policy if exists "Writers and admins can delete visits" on public.visits;
create policy "Writers and admins can delete visits"
  on public.visits for delete
  to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

-- Tell the site's data service about the new table right away.
notify pgrst, 'reload schema';
