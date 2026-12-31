-- Ranch Info and Emergencies page. Run this in the Supabase SQL Editor after
-- schema.sql. It is safe to run again: it keeps what has been typed in.
--
-- This repository is public. Never put real codes, passwords, addresses or phone
-- numbers in this file. Admins type them in on the site.

create table if not exists public.ranch_info (
  key text primary key,
  body text not null default '' check (length(body) <= 5000),
  updated_at timestamptz not null default now()
);

-- One row for each section of the page. The keys match lib/ranch-info.ts.
insert into public.ranch_info (key)
values ('address'), ('hospital'), ('contacts'), ('safety'), ('directions'),
  ('gate'), ('wifi'), ('opening'), ('closing'), ('other')
on conflict (key) do nothing;

alter table public.ranch_info enable row level security;

-- The site can only change the text of a section, not add or remove sections.
revoke all on public.ranch_info from anon, authenticated;
grant select on public.ranch_info to authenticated;
grant update (body) on public.ranch_info to authenticated;

create or replace function private.date_ranch_info()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

revoke all on function private.date_ranch_info() from public;

drop trigger if exists date_ranch_info on public.ranch_info;
create trigger date_ranch_info
  before update on public.ranch_info
  for each row execute procedure private.date_ranch_info();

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

-- Every approved member can read the page. Only admins can change it.
drop policy if exists "Approved members can view ranch info" on public.ranch_info;
create policy "Approved members can view ranch info"
  on public.ranch_info for select
  to authenticated
  using (private.is_approved());

drop policy if exists "Admins can update ranch info" on public.ranch_info;
create policy "Admins can update ranch info"
  on public.ranch_info for update
  to authenticated
  using (private.is_admin())
  with check (private.is_admin());

-- Tell the site's data service about the new table right away.
notify pgrst, 'reload schema';
