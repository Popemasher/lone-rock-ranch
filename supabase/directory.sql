-- Family directory. Run this in the Supabase SQL Editor after schema.sql.
-- It is safe to run again: it keeps existing contacts and replaces the rules.
--
-- This repository is public. Never put real contact details in this file.

create table if not exists public.contacts (
  id uuid primary key default gen_random_uuid(),
  full_name text not null check (btrim(full_name) <> '' and length(full_name) <= 200),
  family_group text check (length(family_group) <= 200),
  phone text check (length(phone) <= 200),
  other_phone text check (length(other_phone) <= 200),
  email text check (length(email) <= 200),
  address text check (length(address) <= 500),
  notes text check (length(notes) <= 1000),
  created_at timestamptz not null default now()
);

-- Shown instead of the first name. Added after the table was first created.
alter table public.contacts
  add column if not exists nickname text check (length(nickname) <= 100);

alter table public.contacts enable row level security;

revoke all on public.contacts from anon, authenticated;
grant select, insert, update, delete on public.contacts to authenticated;

-- Is the signed-in user an approved member? Like private.is_admin() in
-- schema.sql, this reads profiles without triggering the policies on profiles.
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

drop policy if exists "Approved members can view contacts" on public.contacts;
create policy "Approved members can view contacts"
  on public.contacts for select
  to authenticated
  using (private.is_approved());

drop policy if exists "Admins can add contacts" on public.contacts;
create policy "Admins can add contacts"
  on public.contacts for insert
  to authenticated
  with check (private.is_admin());

drop policy if exists "Admins can update contacts" on public.contacts;
create policy "Admins can update contacts"
  on public.contacts for update
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

drop policy if exists "Admins can delete contacts" on public.contacts;
create policy "Admins can delete contacts"
  on public.contacts for delete
  to authenticated
  using (private.is_admin());
