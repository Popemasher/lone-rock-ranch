-- Finances starting page: ranch account balances, the yearly budget, and what
-- was spent. Run this in the Supabase SQL Editor after schema.sql. It is safe
-- to run again: it keeps everything already entered and replaces the rules.
--
-- This repository is public. Never put real balances or spending in this file.

create table if not exists public.ranch_accounts (
  id uuid primary key default gen_random_uuid(),
  name text not null check (btrim(name) <> '' and length(name) <= 100),
  balance numeric(13, 2),
  as_of date,
  position integer not null default 0
);

create table if not exists public.budget_items (
  id uuid primary key default gen_random_uuid(),
  year integer not null check (year between 1900 and 2200),
  category text not null check (btrim(category) <> '' and length(category) <= 100),
  amount numeric(11, 2) not null check (amount >= 0),
  unique (id, year)
);

create table if not exists public.expenses (
  id uuid primary key default gen_random_uuid(),
  spent_on date not null check (spent_on between '1900-01-01' and '2200-12-31'),
  year integer not null generated always as (extract(year from spent_on)::integer) stored,
  description text not null check (btrim(description) <> '' and length(description) <= 300),
  -- Negative for a refund.
  amount numeric(11, 2) not null check (amount <> 0),
  budget_item_id uuid,
  created_at timestamptz not null default now(),
  -- Spending counts only against its own year's budget, and a budget line that
  -- has spending can't be deleted.
  foreign key (budget_item_id, year) references public.budget_items (id, year)
);

create index if not exists expenses_year on public.expenses (year);

alter table public.ranch_accounts enable row level security;
alter table public.budget_items enable row level security;
alter table public.expenses enable row level security;

revoke all on public.ranch_accounts, public.budget_items, public.expenses
  from anon, authenticated;
grant select, insert, update, delete
  on public.ranch_accounts, public.budget_items, public.expenses to authenticated;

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

-- Approved members can see the balances and the budget. Only admins can change
-- anything, or see individual expenses.
drop policy if exists "Approved members can view accounts" on public.ranch_accounts;
create policy "Approved members can view accounts"
  on public.ranch_accounts for select
  to authenticated
  using (private.is_approved());

drop policy if exists "Admins can change accounts" on public.ranch_accounts;
create policy "Admins can change accounts"
  on public.ranch_accounts for all
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

drop policy if exists "Approved members can view the budget" on public.budget_items;
create policy "Approved members can view the budget"
  on public.budget_items for select
  to authenticated
  using (private.is_approved());

drop policy if exists "Admins can change the budget" on public.budget_items;
create policy "Admins can change the budget"
  on public.budget_items for all
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

-- An earlier version of this file let members see individual expenses.
drop policy if exists "Approved members can view spending" on public.expenses;

drop policy if exists "Admins can change spending" on public.expenses;
create policy "Admins can change spending"
  on public.expenses for all
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

-- What was spent in each budget category, for every approved member. Members
-- can't read the expenses themselves, so this adds them up with the owner's
-- rights and returns only the totals. A null id is spending outside the budget.
create or replace function public.spending_totals(p_year integer)
returns table (budget_item_id uuid, spent numeric)
language sql
stable
security definer set search_path = ''
as $$
  select e.budget_item_id, sum(e.amount)
  from public.expenses e
  where e.year = p_year and private.is_approved()
  group by e.budget_item_id;
$$;

revoke all on function public.spending_totals(integer) from public, anon;
grant execute on function public.spending_totals(integer) to authenticated;

-- Saves a year's whole budget in one step, so it is never half saved. It runs
-- with the caller's own rights, so the policies above still apply. A line with
-- an id and no category is removed, and a line with no id is added.
create or replace function public.save_budget(p_year integer, p_rows jsonb)
returns void
language plpgsql
security invoker set search_path = ''
as $$
begin
  if not private.is_admin() then
    raise exception 'Not authorized';
  end if;

  delete from public.budget_items b
  using jsonb_to_recordset(p_rows) as r (id uuid, category text)
  where b.id = r.id and b.year = p_year and r.category is null;

  update public.budget_items b
  set category = r.category, amount = r.amount
  from jsonb_to_recordset(p_rows) as r (id uuid, category text, amount numeric)
  where b.id = r.id and b.year = p_year and r.category is not null;

  insert into public.budget_items (year, category, amount)
  select p_year, r.category, r.amount
  from jsonb_to_recordset(p_rows) as r (id uuid, category text, amount numeric)
  where r.id is null and r.category is not null;
end;
$$;

revoke all on function public.save_budget(integer, jsonb) from public, anon;
grant execute on function public.save_budget(integer, jsonb) to authenticated;

-- The first time, start with the ranch's three accounts, without balances.
insert into public.ranch_accounts (name, position)
select v.name, v.position
from (values ('Checking', 1), ('Short-term savings', 2), ('Endowment', 3)) as v (name, position)
where not exists (select 1 from public.ranch_accounts);

-- Tell the site's data service about the new tables right away.
notify pgrst, 'reload schema';

select name from public.ranch_accounts order by position;
