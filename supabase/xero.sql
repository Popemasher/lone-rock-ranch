-- The Xero connection: nightly balances, spending by category, and the budget.
-- Run this in the Supabase SQL Editor after budget.sql. It is safe to run again:
-- it keeps the connection and everything already entered.
--
-- This repository is public. Never put real figures or keys in this file.

-- The one connection to Xero. It holds the site's permission to read Xero, so
-- no member can read it, not even an admin. Only the site's server can.
create table if not exists public.xero_connection (
  id boolean primary key default true check (id),
  tenant_id text not null,
  org_name text not null,
  refresh_token text not null,
  access_token text not null,
  access_expires_at timestamptz not null,
  -- Null while the budget is typed in on the site.
  budget_id text,
  attempted_at timestamptz,
  synced_at timestamptz,
  last_error text
);

alter table public.xero_connection enable row level security;
revoke all on public.xero_connection from anon, authenticated;
grant select, insert, update, delete on public.xero_connection to service_role;

-- Which Xero bank account feeds a ranch account. Null means typed in by hand.
alter table public.ranch_accounts add column if not exists xero_account_id text unique;

-- Which Xero expense account a budget line belongs to.
alter table public.budget_items add column if not exists xero_account_id text;
create unique index if not exists budget_items_xero_account
  on public.budget_items (year, xero_account_id);

-- What Xero says was spent in each category. These are totals only, so every
-- primary member may read them. Only the site's server can change them.
create table if not exists public.xero_spending (
  budget_item_id uuid primary key,
  year integer not null,
  amount numeric(13, 2) not null,
  foreign key (budget_item_id, year)
    references public.budget_items (id, year) on delete cascade
);

create index if not exists xero_spending_year on public.xero_spending (year);

alter table public.xero_spending enable row level security;
revoke all on public.xero_spending from anon, authenticated;
grant select on public.xero_spending to authenticated;

-- An earlier version of this file let every approved member read them.
drop policy if exists "Approved members can view Xero spending" on public.xero_spending;
drop policy if exists "Primary members can view Xero spending" on public.xero_spending;
create policy "Primary members can view Xero spending"
  on public.xero_spending for select
  to authenticated
  using (private.can_view_finances());

-- Saves one night's figures in one step, so they are never half saved.
--   p_accounts: [{ "id": Xero account, "balance": 1.00 }]
--   p_years:    [{ "year": 2026, "categories":
--                 [{ "id": Xero account, "name": "Repairs", "spent": 1.00, "budget": 1.00 or null }] }]
create or replace function public.save_xero_figures(p_day date, p_accounts jsonb, p_years jsonb)
returns void
language plpgsql
security definer set search_path = ''
as $$
declare
  y record;
  c record;
  item uuid;
begin
  update public.ranch_accounts a
  set balance = r.balance, as_of = p_day
  from jsonb_to_recordset(p_accounts) as r (id text, balance numeric)
  where a.xero_account_id = r.id;

  for y in select * from jsonb_to_recordset(p_years) as r (year integer, categories jsonb) loop
    delete from public.xero_spending where year = y.year;

    for c in
      select * from jsonb_to_recordset(y.categories)
        as r (id text, name text, spent numeric, budget numeric)
      order by r.name, r.id
    loop
      select b.id into item from public.budget_items b
      where b.year = y.year and b.xero_account_id = c.id;

      -- Otherwise use a line that was typed in under the same name, or under
      -- the name this category was given in another year.
      if item is null then
        select b.id into item from public.budget_items b
        where b.year = y.year and b.xero_account_id is null
          and (lower(b.category) = lower(c.name) or lower(b.category) in (
            select lower(o.category) from public.budget_items o where o.xero_account_id = c.id
          ))
        order by lower(b.category) = lower(c.name), b.id
        limit 1;
        update public.budget_items set xero_account_id = c.id where id = item;
      end if;

      if item is null then
        insert into public.budget_items (year, category, amount, xero_account_id)
        values (y.year, c.name, 0, c.id)
        returning id into item;
      end if;

      if c.budget is not null then
        update public.budget_items set amount = greatest(c.budget, 0) where id = item;
      end if;

      insert into public.xero_spending (budget_item_id, year, amount)
      values (item, y.year, c.spent);
    end loop;
  end loop;
end;
$$;

revoke all on function public.save_xero_figures(date, jsonb, jsonb)
  from public, anon, authenticated;
grant execute on function public.save_xero_figures(date, jsonb, jsonb) to service_role;

-- Tell the site's data service about the new tables right away.
notify pgrst, 'reload schema';

select 'Xero tables are ready' as result;
