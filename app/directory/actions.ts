"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { CONTACT_FIELDS } from "@/lib/contacts";

export type FormState = { error: string; values: Record<string, string> };

export async function saveContact(
  id: string | null,
  _previous: FormState,
  formData: FormData
): Promise<FormState> {
  const { supabase, isAdmin } = await requireMember();

  const values: Record<string, string> = {};
  for (const field of CONTACT_FIELDS) {
    values[field.name] = String(formData.get(field.name) ?? "").trim();
  }

  if (!isAdmin) return { error: "Only admins can change the directory.", values };
  if (!values.full_name) return { error: "Please enter a name.", values };
  const tooLong = CONTACT_FIELDS.find((f) => values[f.name].length > f.max);
  if (tooLong) return { error: `${tooLong.label} is too long.`, values };

  const row: Record<string, string | null> = Object.fromEntries(
    Object.entries(values).map(([name, value]) => [name, value || null])
  );

  // Asking for the row back shows whether the database really changed one.
  const save = () =>
    id
      ? supabase.from("contacts").update(row).eq("id", id).select("id")
      : supabase.from("contacts").insert(row).select("id");
  let { data, error } = await save();

  // PGRST204: the database doesn't have the nickname column yet.
  if (error?.code === "PGRST204" && error.message.includes("nickname")) {
    if (values.nickname)
      return {
        error: "Nicknames need a database update first: run supabase/directory.sql in Supabase.",
        values,
      };
    delete row.nickname;
    ({ data, error } = await save());
  }

  if (error || !data?.length)
    return { error: "This contact could not be saved. Please try again.", values };

  revalidatePath("/directory");
  redirect("/directory");
}

export async function deleteContact(id: string) {
  const { supabase, isAdmin } = await requireMember();
  if (!isAdmin) throw new Error("Not authorized");

  const { error } = await supabase.from("contacts").delete().eq("id", id);
  if (error) throw new Error("Could not delete this contact");

  revalidatePath("/directory");
  redirect("/directory");
}
