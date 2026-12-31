"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import { MAX_BODY } from "@/lib/ranch-info";

export type RanchInfoFormState = { error: string; body: string };

export async function saveRanchInfo(
  key: string,
  _previous: RanchInfoFormState,
  formData: FormData
): Promise<RanchInfoFormState> {
  const { supabase } = await requireAdmin();

  // Browsers send line breaks as two characters, which would count twice.
  const body = String(formData.get("body") ?? "").replace(/\r\n/g, "\n").trim();
  if (body.length > MAX_BODY) return { error: "This is too long.", body };

  // Asking for the row back shows whether the database really changed one.
  const { data, error } = await supabase
    .from("ranch_info")
    .update({ body })
    .eq("key", key)
    .select("key");
  if (error) console.error(error);
  if (error || !data?.length)
    return { error: "This could not be saved. Please try again.", body };

  revalidatePath("/ranch-info");
  redirect("/ranch-info");
}
