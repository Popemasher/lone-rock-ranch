-- Family photo albums. Run this in the Supabase SQL Editor after schema.sql and
-- log-book.sql. It is safe to run again: it keeps existing albums and photos.
--
-- This repository is public. Never put real names or photos in it.

do $$
begin
  if to_regclass('public.visits') is null then
    raise exception 'The log book step needs to be run first. Nothing was changed.';
  end if;
end;
$$;

create table if not exists public.albums (
  id uuid primary key default gen_random_uuid(),
  title text not null check (btrim(title) <> '' and length(title) <= 120),
  -- Set when the album belongs to a visit in the log book. The album stays if
  -- the visit is deleted.
  visit_id uuid unique references public.visits (id) on delete set null,
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  author_name text,
  created_at timestamptz not null default now()
);

create table if not exists public.photos (
  -- The pictures are in the "photos" storage bucket as <id>/full.jpg and
  -- <id>/thumb.jpg.
  id uuid primary key,
  -- An album can't be deleted while it still has photos in it.
  album_id uuid not null references public.albums (id) on delete restrict,
  width int not null check (width between 1 and 10000),
  height int not null check (height between 1 and 10000),
  caption text not null default '' check (length(caption) <= 500),
  people text not null default '' check (length(people) <= 300),
  taken_on date check (taken_on >= '1800-01-01'),
  -- Whether the full-size original has reached the ranch's Google Drive.
  original_saved boolean not null default false,
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  author_name text,
  created_at timestamptz not null default now()
);

create index if not exists photos_album on public.photos (album_id);

alter table public.albums enable row level security;
alter table public.photos enable row level security;

-- Members can fill in only these columns, so nobody can add a photo as someone
-- else. The database records who added it.
revoke all on public.albums, public.photos from anon, authenticated;
grant select, delete on public.albums, public.photos to authenticated;
grant insert (title, visit_id), update (title) on public.albums to authenticated;
grant insert (id, album_id, width, height, caption, people, taken_on),
  update (caption, people, taken_on, original_saved) on public.photos to authenticated;

-- Members can't read each other's profiles, so keep the person's name here.
create or replace function private.sign_photo()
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

revoke all on function private.sign_photo() from public;

drop trigger if exists sign_album on public.albums;
create trigger sign_album before insert on public.albums
  for each row execute procedure private.sign_photo();

drop trigger if exists sign_photo on public.photos;
create trigger sign_photo before insert on public.photos
  for each row execute procedure private.sign_photo();

-- The same function as in directory.sql and log-book.sql.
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

-- Any approved member can see everything, start an album and add to any album.
drop policy if exists "Approved members can view albums" on public.albums;
create policy "Approved members can view albums"
  on public.albums for select to authenticated
  using (private.is_approved());

drop policy if exists "Approved members can add albums" on public.albums;
create policy "Approved members can add albums"
  on public.albums for insert to authenticated
  with check (private.is_approved() and created_by = auth.uid());

drop policy if exists "Owners and admins can update albums" on public.albums;
create policy "Owners and admins can update albums"
  on public.albums for update to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()))
  with check (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

drop policy if exists "Owners and admins can delete albums" on public.albums;
create policy "Owners and admins can delete albums"
  on public.albums for delete to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

drop policy if exists "Approved members can view photos" on public.photos;
create policy "Approved members can view photos"
  on public.photos for select to authenticated
  using (private.is_approved());

drop policy if exists "Approved members can add photos" on public.photos;
create policy "Approved members can add photos"
  on public.photos for insert to authenticated
  with check (private.is_approved() and created_by = auth.uid());

drop policy if exists "Owners and admins can update photos" on public.photos;
create policy "Owners and admins can update photos"
  on public.photos for update to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()))
  with check (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

drop policy if exists "Owners and admins can delete photos" on public.photos;
create policy "Owners and admins can delete photos"
  on public.photos for delete to authenticated
  using (private.is_admin() or (private.is_approved() and created_by = auth.uid()));

-- Each album with its number of photos and the first few of them. It follows
-- the rules above for whoever is asking.
create or replace view public.album_summaries
with (security_invoker = true) as
  select a.id, a.title, a.visit_id, a.created_by, a.author_name, a.created_at,
    (select count(*) from public.photos p where p.album_id = a.id)::int as photo_count,
    array(
      select p.id from public.photos p where p.album_id = a.id
      order by p.taken_on nulls last, p.created_at, p.id limit 4
    ) as preview_ids
  from public.albums a;

revoke all on public.album_summaries from anon, authenticated;
grant select on public.album_summaries to authenticated;

-- The pictures themselves. The bucket is private: a picture opens only through
-- a temporary link that the site makes for an approved member.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', false, 5242880, array['image/jpeg'])
on conflict (id) do update set
  public = excluded.public,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Approved members can view photo files" on storage.objects;
create policy "Approved members can view photo files"
  on storage.objects for select to authenticated
  using (bucket_id = 'photos' and private.is_approved());

drop policy if exists "Approved members can add photo files" on storage.objects;
create policy "Approved members can add photo files"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'photos' and private.is_approved()
    and name ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/(full|thumb)\.jpg$'
  );

drop policy if exists "Owners and admins can delete photo files" on storage.objects;
create policy "Owners and admins can delete photo files"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'photos'
    and (private.is_admin() or (private.is_approved() and owner_id = auth.uid()::text))
  );

-- Tell the site's data service about the new tables right away.
notify pgrst, 'reload schema';
