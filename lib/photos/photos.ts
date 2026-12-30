import type { SupabaseClient } from "@supabase/supabase-js";

export type Album = {
  id: string;
  title: string;
  visit_id: string | null;
  created_by: string | null;
  author_name: string | null;
};

export type AlbumSummary = Album & { photo_count: number; preview_ids: string[] };

export type Photo = {
  id: string;
  album_id: string;
  width: number;
  height: number;
  caption: string;
  people: string;
  taken_on: string | null;
  original_saved: boolean;
  created_by: string | null;
  author_name: string | null;
};

// These limits match the checks in supabase/photos.sql.
export const BUCKET = "photos";
export const MAX_ALBUM_TITLE = 120;
export const MAX_CAPTION = 500;
export const MAX_PEOPLE = 300;
export const EARLIEST_PHOTO = "1800-01-01";

export const MAX_ORIGINAL_BYTES = 100 * 1024 * 1024;

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const isId = (value: unknown): value is string =>
  typeof value === "string" && UUID.test(value);

export type Size = "full" | "thumb";
export const photoPath = (id: string, size: Size) => `${id}/${size}.jpg`;

export const countPhotos = (count: number) => `${count} ${count === 1 ? "photo" : "photos"}`;

const BATCH = 500;
export function batches<T>(items: T[], size = BATCH): T[][] {
  const result: T[][] = [];
  for (let i = 0; i < items.length; i += size) result.push(items.slice(i, i + size));
  return result;
}

// Every photo in an album, oldest first. The database returns at most 1,000
// rows at a time.
export async function albumPhotos(supabase: SupabaseClient, albumId: string) {
  const photos: Photo[] = [];
  for (;;) {
    const { data, error } = await supabase
      .from("photos")
      .select("*")
      .eq("album_id", albumId)
      .order("taken_on", { ascending: true, nullsFirst: false })
      .order("created_at", { ascending: true })
      .order("id", { ascending: true })
      .range(photos.length, photos.length + BATCH - 1)
      .returns<Photo[]>();
    if (error) throw new Error("The photos could not be loaded");
    photos.push(...data);
    if (data.length < BATCH) return photos;
  }
}

// Temporary links to private pictures, by photo id. The database only makes
// them for approved members, and they stop working after four hours.
export async function photoLinks(supabase: SupabaseClient, ids: string[], size: Size) {
  const links: Record<string, string> = {};
  for (const batch of batches(ids)) {
    const { data, error } = await supabase.storage
      .from(BUCKET)
      .createSignedUrls(batch.map((id) => photoPath(id, size)), 4 * 60 * 60);
    if (error) console.error(error);
    data?.forEach((link, i) => {
      if (link.signedUrl) links[batch[i]] = link.signedUrl;
    });
  }
  return links;
}
