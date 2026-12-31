"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import {
  BUCKET,
  extensionOf,
  filePath,
  fileType,
  isId,
  MAX_FILE_NAME,
  MAX_NOTE,
  MAX_TITLE,
  type RanchDocument,
} from "@/lib/documents";

type StoredFile = Pick<RanchDocument, "file_id" | "file_ext">;

// Saves a document whose file, if it has a new one, is already in storage.
// Saving the same thing twice is harmless, so the form can simply try again.
export async function saveDocument(
  id: string,
  details: { title: string; note: string },
  file: { id: string; name: string } | null
): Promise<{ error: string }> {
  const { supabase } = await requireAdmin();
  const title = String(details.title ?? "").trim();
  const note = String(details.note ?? "").trim();
  if (!isId(id) || (file && !isId(file.id))) return { error: "Please try again." };
  if (!title) return { error: "Please enter a name for the document." };
  if (title.length > MAX_TITLE) return { error: "The name is too long." };
  if (note.length > MAX_NOTE) return { error: "The note is too long." };

  const row: Partial<RanchDocument> = { title, note };
  if (file) {
    row.file_id = file.id;
    row.file_name = String(file.name);
    row.file_ext = extensionOf(row.file_name);
    if (!fileType(row.file_ext)) return { error: "This kind of file can't be added." };
    if (row.file_name.length > MAX_FILE_NAME) return { error: "The file's name is too long." };
  }

  const { data: before, error: readError } = await supabase
    .from("documents")
    .select("file_id, file_ext")
    .eq("id", id)
    .maybeSingle<StoredFile>();
  if (readError || (!before && !file)) {
    if (readError) console.error(readError);
    return { error: "This document could not be saved. Please try again." };
  }

  const { data, error } = before
    ? await supabase.from("documents").update(row).eq("id", id).select("id")
    : await supabase.from("documents").insert({ id, ...row }).select("id");
  if (error || !data?.length) {
    if (error) console.error(error);
    return { error: "This document could not be saved. Please try again." };
  }

  // The new version is in place, so a problem removing the old file is only noted.
  if (before && file && before.file_id !== file.id) {
    const { error: removeError } = await supabase.storage.from(BUCKET).remove([filePath(before)]);
    if (removeError) console.error(removeError);
  }

  revalidatePath("/documents");
  return { error: "" };
}

export async function deleteDocument(id: string) {
  const { supabase } = await requireAdmin();
  const { data: document } = await supabase
    .from("documents")
    .select("file_id, file_ext")
    .eq("id", id)
    .maybeSingle<StoredFile>();
  if (!document) throw new Error("Could not delete this document");

  const { error: removeError } = await supabase.storage.from(BUCKET).remove([filePath(document)]);
  if (removeError) throw new Error("Could not delete this document's file");
  const { data, error } = await supabase.from("documents").delete().eq("id", id).select("id");
  if (error || !data?.length) throw new Error("Could not delete this document");

  revalidatePath("/documents");
  redirect("/documents");
}
