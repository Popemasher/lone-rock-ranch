-- Finances: a private page for each primary member. Run this in the Supabase
-- SQL Editor after schema.sql. It is safe to run again: it keeps everything
-- already entered and replaces the rules.
--
-- This repository is public. Never put real names, shares or amounts in this file.

create table if not exists public.finance_members (
  id uuid primary key default gen_random_uuid(),
  full_name text not null check (btrim(full_name) <> '' and length(full_name) <= 200),
  email text check (length(email) <= 200),
  -- The sign-in account that may open this page. Only an admin can set it.
  profile_id uuid unique references public.profiles (id) on delete set null,
  ownership_percent numeric(7, 4) check (ownership_percent between 0 and 100),
  annual_contribution numeric(11, 2) check (annual_contribution >= 0),
  created_at timestamptz not null default now()
);

create table if not exists public.finance_contributions (
  member_id uuid not null references public.finance_members (id) on delete cascade,
  year integer not null check (year between 1900 and 2200),
  amount numeric(11, 2) not null check (amount >= 0),
  primary key (member_id, year)
);

alter table public.finance_members enable row level security;
alter table public.finance_contributions enable row level security;

revoke all on public.finance_members, public.finance_contributions from anon, authenticated;
grant select, insert, update, delete
  on public.finance_members, public.finance_contributions to authenticated;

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

-- May the signed-in user see the ranch's balances, budget and spending? Only
-- admins, and approved accounts that an admin has connected to a page above.
-- Other approved members of the site can't. budget.sql and xero.sql use this.
create or replace function private.can_view_finances()
returns boolean
language sql
stable
security definer set search_path = ''
as $$
  select private.is_admin() or (
    private.is_approved() and exists (
      select 1 from public.finance_members where profile_id = auth.uid()
    )
  );
$$;

revoke all on function private.can_view_finances() from public;
grant execute on function private.can_view_finances() to authenticated;

-- Members can read only the page connected to their own account, and can't
-- change anything. Admins can read and change every page.
drop policy if exists "Members can view their own finances" on public.finance_members;
create policy "Members can view their own finances"
  on public.finance_members for select
  to authenticated
  using (private.is_admin() or (private.is_approved() and profile_id = auth.uid()));

drop policy if exists "Admins can add finance members" on public.finance_members;
create policy "Admins can add finance members"
  on public.finance_members for insert
  to authenticated
  with check (private.is_admin());

drop policy if exists "Admins can update finance members" on public.finance_members;
create policy "Admins can update finance members"
  on public.finance_members for update
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

drop policy if exists "Admins can delete finance members" on public.finance_members;
create policy "Admins can delete finance members"
  on public.finance_members for delete
  to authenticated
  using (private.is_admin());

drop policy if exists "Members can view their own contributions" on public.finance_contributions;
create policy "Members can view their own contributions"
  on public.finance_contributions for select
  to authenticated
  using (
    private.is_admin()
    or (
      private.is_approved()
      and exists (
        select 1 from public.finance_members m
        where m.id = member_id and m.profile_id = auth.uid()
      )
    )
  );

drop policy if exists "Admins can add contributions" on public.finance_contributions;
create policy "Admins can add contributions"
  on public.finance_contributions for insert
  to authenticated
  with check (private.is_admin());

drop policy if exists "Admins can update contributions" on public.finance_contributions;
create policy "Admins can update contributions"
  on public.finance_contributions for update
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

drop policy if exists "Admins can delete contributions" on public.finance_contributions;
create policy "Admins can delete contributions"
  on public.finance_contributions for delete
  to authenticated
  using (private.is_admin());

-- Saves the whole "Enter amounts" page in one step, so it is never half saved.
-- It runs with the caller's own rights, so the policies above still apply.
-- A blank contribution removes that year's entry. Zero is kept as zero.
create or replace function public.save_finance_amounts(p_year integer, p_rows jsonb)
returns void
language plpgsql
security invoker set search_path = ''
as $$
begin
  if not private.is_admin() then
    raise exception 'Not authorized';
  end if;

  update public.finance_members m
  set ownership_percent = r.ownership_percent,
      annual_contribution = r.annual_contribution
  from jsonb_to_recordset(p_rows)
    as r (id uuid, ownership_percent numeric, annual_contribution numeric)
  where m.id = r.id;

  delete from public.finance_contributions c
  using jsonb_to_recordset(p_rows) as r (id uuid, amount numeric)
  where c.member_id = r.id and c.year = p_year and r.amount is null;

  insert into public.finance_contributions (member_id, year, amount)
  select r.id, p_year, r.amount
  from jsonb_to_recordset(p_rows) as r (id uuid, amount numeric)
  where r.amount is not null
  on conflict (member_id, year) do update set amount = excluded.amount;
end;
$$;

revoke all on function public.save_finance_amounts(integer, jsonb) from public, anon;
grant execute on function public.save_finance_amounts(integer, jsonb) to authenticated;

-- Add the primary members on the site: Finances > Add a member. The family
-- directory also lists people who aren't primary members, so don't copy it here.

-- Tell the site's data service about the new tables right away.
notify pgrst, 'reload schema';

select count(*) as members_in_finances from public.finance_members;
