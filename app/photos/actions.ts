"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import type { SupabaseClient } from "@supabase/supabase-js";
import { requireMember } from "@/lib/auth";
import { isDay } from "@/lib/calendar/dates";
import { visitDates, type Visit } from "@/lib/visits";
import { driveConnected, trashInDrive } from "@/lib/photos/drive";
import {
  albumPhotos,
  batches,
  BUCKET,
  EARLIEST_PHOTO,
  isId,
  MAX_ALBUM_TITLE,
  MAX_CAPTION,
  MAX_PEOPLE,
  photoPath,
} from "@/lib/photos/photos";

export type AlbumFormState = { error: string; title: string };

export async function saveAlbum(
  id: string | null,
  _previous: AlbumFormState,
  formData: FormData
): Promise<AlbumFormState> {
  const { supabase } = await requireMember();
  const title = String(formData.get("title") ?? "").trim();
  if (!title) return { error: "Please enter a name for the album.", title };
  if (title.length > MAX_ALBUM_TITLE) return { error: "The name is too long.", title };

  // The database decides who may change an album. Asking for the row back shows
  // whether it really changed one.
  const { data, error } = id
    ? await supabase.from("albums").update({ title }).eq("id", id).select("id")
    : await supabase.from("albums").insert({ title }).select("id");
  if (error) console.error(error);
  if (error || !data?.length)
    return { error: "This album could not be saved. Please try again.", title };

  revalidatePath("/photos");
  redirect(id ? `/photos/${id}` : `/photos/${data[0].id}/add`);
}

// Opens the album of a log book visit, starting one if it has none yet.
export async function addVisitPhotos(visitId: string) {
  const { supabase } = await requireMember();
  const find = async () => {
    const { data } = await supabase
      .from("albums")
      .select("id")
      .eq("visit_id", visitId)
      .maybeSingle<{ id: string }>();
    return data?.id;
  };

  let albumId = await find();
  if (!albumId) {
    const { data: visit } = await supabase
      .from("visits")
      .select("*")
      .eq("id", visitId)
      .maybeSingle<Visit>();
    if (!visit) throw new Error("This visit is no longer in the log book");
    const { data } = await supabase
      .from("albums")
      .insert({ title: `Visit, ${visitDates(visit)}`, visit_id: visitId })
      .select("id");
    // Two people may have started it at the same moment.
    albumId = data?.[0]?.id ?? (await find());
  }
  if (!albumId) throw new Error("Could not start an album for this visit");
  redirect(`/photos/${albumId}/add`);
}

type Details = { caption: string; people: string; takenOn: string };

function checkDetails({ caption, people, takenOn }: Details) {
  const row = {
    // Browsers send line breaks as two characters, which would count twice.
    caption: String(caption ?? "").replace(/\r\n/g, "\n").trim(),
    people: String(people ?? "").trim(),
    taken_on: String(takenOn ?? "").trim() || null,
  };
  if (row.caption.length > MAX_CAPTION) return { error: "The caption is too long." };
  if (row.people.length > MAX_PEOPLE) return { error: "The list of people is too long." };
  if (row.taken_on && (!isDay(row.taken_on) || row.taken_on < EARLIEST_PHOTO))
    return { error: "Please check the date." };
  return { row };
}

// Records a photo whose smaller copies are already in storage.
export async function addPhoto(
  photo: { id: string; albumId: string; width: number; height: number } & Details
): Promise<{ error: string }> {
  const { supabase, userId } = await requireMember();
  const { row, error: problem } = checkDetails(photo);
  if (!row) return { error: problem };
  if (!isId(photo.id) || !isId(photo.albumId)) return { error: "Please try again." };

  const { error } = await supabase.from("photos").insert({
    id: photo.id,
    album_id: photo.albumId,
    width: photo.width,
    height: photo.height,
    ...row,
  });
  if (!error) return { error: "" };
  // 23505: an earlier try got through, although its answer was lost.
  if (error.code === "23505") {
    const { data } = await supabase
      .from("photos")
      .select("id")
      .eq("id", photo.id)
      .eq("created_by", userId);
    if (data?.length) return { error: "" };
  }
  console.error(error);
  return { error: "This photo could not be added." };
}

export type PhotoFormState = { error: string; values: Details };

export async function savePhoto(
  albumId: string,
  id: string,
  _previous: PhotoFormState,
  formData: FormData
): Promise<PhotoFormState> {
  const { supabase } = await requireMember();
  const read = (name: string) => String(formData.get(name) ?? "");
  const values = { caption: read("caption"), people: read("people"), takenOn: read("takenOn") };
  const { row, error: problem } = checkDetails(values);
  if (!row) return { error: problem, values };

  const { data, error } = await supabase.from("photos").update(row).eq("id", id).select("id");
  if (error) console.error(error);
  if (error || !data?.length)
    return { error: "This photo could not be saved. Please try again.", values };

  revalidatePath(`/photos/${albumId}`);
  redirect(`/photos/${albumId}`);
}

// Storage quietly skips files the member may not delete, so callers check that
// the photos are the member's own first.
async function removeFiles(supabase: SupabaseClient, ids: string[]) {
  for (const batch of batches(ids.flatMap((id) => [photoPath(id, "full"), photoPath(id, "thumb")]))) {
    const { error } = await supabase.storage.from(BUCKET).remove(batch);
    if (error) throw new Error("Could not delete the pictures");
  }
}

// The site's own copy is already gone, so a problem at Google is only noted.
async function trashOriginals(key: "photoId" | "albumId", id: string) {
  if (!driveConnected()) return;
  try {
    await trashInDrive(key, id);
  } catch (error) {
    console.error(error);
  }
}

export async function deletePhoto(id: string) {
  const { supabase, userId, isAdmin } = await requireMember();
  const { data: photo } = await supabase
    .from("photos")
    .select("album_id, created_by")
    .eq("id", id)
    .maybeSingle<{ album_id: string; created_by: string | null }>();
  if (!photo || (!isAdmin && photo.created_by !== userId))
    throw new Error("Could not delete this photo");

  await removeFiles(supabase, [id]);
  const { data, error } = await supabase.from("photos").delete().eq("id", id).select("id");
  if (error || !data?.length) throw new Error("Could not delete this photo");
  await trashOriginals("photoId", id);

  revalidatePath(`/photos/${photo.album_id}`);
  redirect(`/photos/${photo.album_id}`);
}

export async function deleteAlbum(id: string) {
  const { supabase, userId, isAdmin } = await requireMember();
  const { data: album } = await supabase
    .from("albums")
    .select("created_by")
    .eq("id", id)
    .maybeSingle<{ created_by: string | null }>();
  const photos = await albumPhotos(supabase, id);
  const allowed =
    album &&
    (isAdmin ||
      (album.created_by === userId && photos.every((photo) => photo.created_by === userId)));
  if (!allowed) throw new Error("Could not delete this album");

  const ids = photos.map((photo) => photo.id);
  await removeFiles(supabase, ids);
  for (const batch of batches(ids, 100)) {
    const { error } = await supabase.from("photos").delete().in("id", batch);
    if (error) throw new Error("Could not delete the photos");
  }
  // The database refuses if someone added a photo in the meantime.
  const { data, error } = await supabase.from("albums").delete().eq("id", id).select("id");
  if (error || !data?.length) throw new Error("Could not delete this album");
  await trashOriginals("albumId", id);

  revalidatePath("/photos");
  redirect("/photos");
}
