-- Run this in the Supabase SQL Editor (Dashboard > SQL Editor > New query).
-- It is safe to run again: it keeps existing members and replaces the rules.

-- Table that tracks every member and their approval status.
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  full_name text,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);

-- An optional short name to show on what a member posts, instead of full_name.
-- Like is_admin, set it in the Supabase Table Editor.
alter table public.profiles add column if not exists signature text
  check (btrim(signature) <> '' and length(signature) <= 50);

alter table public.profiles enable row level security;

-- Signed-in members can only read rows and change the status column, and the
-- policies below decide which rows. is_admin can't be changed through the app;
-- set it in the Supabase Table Editor.
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (status) on public.profiles to authenticated;

-- Is the signed-in user an approved admin? This is a "security definer" function
-- so that it can read profiles without triggering the policies on profiles again.
-- Querying profiles directly inside those policies fails with "infinite recursion".
create schema if not exists private;
grant usage on schema private to authenticated;

create or replace function private.is_admin()
returns boolean
language sql
stable
security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and is_admin and status = 'approved'
  );
$$;

revoke all on function private.is_admin() from public;
grant execute on function private.is_admin() to authenticated;

-- Members can see their own profile row.
drop policy if exists "Users can view own profile" on public.profiles;
create policy "Users can view own profile"
  on public.profiles for select
  to authenticated
  using (auth.uid() = id);

-- Approved admins can see everyone's profile (needed for the approvals page).
drop policy if exists "Admins can view all profiles" on public.profiles;
create policy "Admins can view all profiles"
  on public.profiles for select
  to authenticated
  using (private.is_admin());

-- Only approved admins can approve or reject members.
drop policy if exists "Admins can update profiles" on public.profiles;
create policy "Admins can update profiles"
  on public.profiles for update
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

-- Automatically create a pending profile row whenever someone signs up.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = public
as $$
begin
  insert into public.profiles (id, email, full_name)
  values (
    new.id,
    new.email,
    new.raw_user_meta_data ->> 'full_name'
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();
