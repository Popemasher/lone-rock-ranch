"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import { MAX_MESSAGE, today } from "@/lib/announcements";
import { isDay } from "@/lib/calendar/dates";

export type AnnouncementFormState = {
  error: string;
  values: { message: string; show_until: string };
};

function refresh() {
  revalidatePath("/announcements");
  revalidatePath("/dashboard");
}

export async function saveAnnouncement(
  id: string | null,
  _previous: AnnouncementFormState,
  formData: FormData
): Promise<AnnouncementFormState> {
  const { supabase } = await requireAdmin();

  // Browsers send line breaks as two characters, which would count twice.
  const read = (name: string) =>
    String(formData.get(name) ?? "").replace(/\r\n/g, "\n").trim();
  const values = { message: read("message"), show_until: read("show_until") };
  const fail = (error: string) => ({ error, values });

  if (!values.message) return fail("Please write the announcement.");
  if (values.message.length > MAX_MESSAGE) return fail("The announcement is too long.");
  if (values.show_until && !isDay(values.show_until)) return fail("Please check the last day.");
  if (values.show_until && values.show_until < today())
    return fail("The last day has already passed. Choose today or later.");

  const row = { message: values.message, show_until: values.show_until || null };
  const { data, error } = id
    ? await supabase.from("announcements").update(row).eq("id", id).select("id")
    : await supabase.from("announcements").insert(row).select("id");
  if (error) console.error(error);
  if (error || !data?.length)
    return fail("This announcement could not be saved. Please try again.");

  refresh();
  redirect("/announcements");
}

export async function deleteAnnouncement(id: string) {
  const { supabase } = await requireAdmin();

  const { data, error } = await supabase
    .from("announcements")
    .delete()
    .eq("id", id)
    .select("id");
  if (error || !data?.length) throw new Error("Could not delete this announcement");

  refresh();
  redirect("/announcements");
}
