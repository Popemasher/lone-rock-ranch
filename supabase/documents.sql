-- Important documents and meeting minutes. Run this in the Supabase SQL Editor after schema.sql.
-- It is safe to run again: it keeps the documents already added.
--
-- This repository is public. Never put the documents themselves in it.

create table if not exists public.documents (
  id uuid primary key,
  title text not null check (btrim(title) <> '' and length(title) <= 150),
  note text not null default '' check (length(note) <= 300),
  -- The file is in the "documents" storage bucket as <file_id>.<file_ext>.
  -- Replacing the file gives it a new file_id.
  file_id uuid not null unique,
  file_ext text not null
    check (file_ext in ('pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png')),
  file_name text not null check (btrim(file_name) <> '' and length(file_name) <= 255),
  file_added_at timestamptz not null default now()
);

-- Meeting minutes are documents that have a meeting date. They are shown on the
-- Meeting Minutes page, not with the other documents.
alter table public.documents
  add column if not exists meeting_date date,
  add column if not exists next_meeting_date date;

alter table public.documents drop constraint if exists documents_meeting_dates;
alter table public.documents add constraint documents_meeting_dates check (
  (meeting_date is null or meeting_date between '1900-01-01' and '2199-12-31')
  and (
    next_meeting_date is null
    or (
      meeting_date is not null
      and next_meeting_date > meeting_date
      and next_meeting_date <= '2199-12-31'
    )
  )
);

alter table public.documents enable row level security;

revoke all on public.documents from anon, authenticated;
grant select, delete on public.documents to authenticated;
grant insert (id, title, note, file_id, file_ext, file_name, meeting_date, next_meeting_date),
  update (title, note, file_id, file_ext, file_name, meeting_date, next_meeting_date)
  on public.documents to authenticated;

-- A replaced file gets a new date. Changing only the name or note doesn't.
create or replace function private.date_document()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.file_id <> old.file_id then
    new.file_added_at := now();
  end if;
  return new;
end;
$$;

revoke all on function private.date_document() from public;

drop trigger if exists date_document on public.documents;
create trigger date_document before update on public.documents
  for each row execute procedure private.date_document();

-- The same function as in directory.sql, log-book.sql and photos.sql.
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

-- Every approved member can see the documents. Only admins can add, change or
-- delete them.
drop policy if exists "Approved members can view documents" on public.documents;
create policy "Approved members can view documents"
  on public.documents for select to authenticated
  using (private.is_approved());

drop policy if exists "Admins can add documents" on public.documents;
create policy "Admins can add documents"
  on public.documents for insert to authenticated
  with check (private.is_admin());

drop policy if exists "Admins can update documents" on public.documents;
create policy "Admins can update documents"
  on public.documents for update to authenticated
  using (private.is_admin())
  with check (private.is_admin());

drop policy if exists "Admins can delete documents" on public.documents;
create policy "Admins can delete documents"
  on public.documents for delete to authenticated
  using (private.is_admin());

-- The files themselves. The bucket is private: a file opens only through a
-- temporary link that the site makes for an approved member.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('documents', 'documents', false, 26214400, array[
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'image/jpeg',
  'image/png'
])
on conflict (id) do update set
  public = excluded.public,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Approved members can view document files" on storage.objects;
create policy "Approved members can view document files"
  on storage.objects for select to authenticated
  using (bucket_id = 'documents' and private.is_approved());

drop policy if exists "Admins can add document files" on storage.objects;
create policy "Admins can add document files"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and private.is_admin());

drop policy if exists "Admins can delete document files" on storage.objects;
create policy "Admins can delete document files"
  on storage.objects for delete to authenticated
  using (bucket_id = 'documents' and private.is_admin());

-- Tell the site's data service about the new table right away.
notify pgrst, 'reload schema';
