-- Run this in the Supabase SQL Editor after schema.sql. It is safe to run again.

-- Calendar apps can't sign in, so the subscription link asks the database
-- whether its member is still approved. This answers only yes or no.
create or replace function public.is_approved_member(member uuid)
returns boolean
language sql
stable
security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = member and status = 'approved'
  );
$$;

revoke all on function public.is_approved_member(uuid) from public;
grant execute on function public.is_approved_member(uuid) to anon, authenticated;
