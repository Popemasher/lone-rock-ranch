"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { isDay, toLocal } from "@/lib/calendar/dates";
import { EARLIEST_DAY, MAX_STORY, MAX_VISITORS } from "@/lib/visits";

export type VisitFormState = { error: string; values: Record<string, string> };

export async function saveVisit(
  id: string | null,
  _previous: VisitFormState,
  formData: FormData
): Promise<VisitFormState> {
  const { supabase } = await requireMember();

  // Browsers send line breaks as two characters, which would count twice.
  const read = (name: string) =>
    String(formData.get(name) ?? "").replace(/\r\n/g, "\n").trim();
  const values = {
    first_day: read("first_day"),
    last_day: read("last_day"),
    visitors: read("visitors"),
    story: read("story"),
  };
  const fail = (error: string) => ({ error, values });

  const row = { ...values, last_day: values.last_day || values.first_day };
  if (!isDay(row.first_day)) return fail("Please choose the first day of the visit.");
  if (row.first_day < EARLIEST_DAY) return fail("Please check the year of the visit.");
  if (row.first_day > toLocal(new Date()).day)
    return fail("That visit hasn't started yet. Upcoming visits go on the calendar.");
  if (!isDay(row.last_day)) return fail("Please choose a valid last day.");
  if (row.last_day < row.first_day) return fail("The last day is before the first day.");
  if (!row.visitors) return fail("Please enter who came.");
  if (row.visitors.length > MAX_VISITORS) return fail("The list of who came is too long.");
  if (!row.story) return fail("Please write something about the visit.");
  if (row.story.length > MAX_STORY) return fail("The story is too long.");

  // The database decides who may change an entry. Asking for the row back
  // shows whether it really changed one.
  const { data, error } = id
    ? await supabase.from("visits").update(row).eq("id", id).select("id")
    : await supabase.from("visits").insert(row).select("id");
  if (error) console.error(error);
  if (error || !data?.length)
    return fail("This entry could not be saved. Please try again.");

  revalidatePath("/log-book");
  redirect("/log-book");
}

export async function deleteVisit(id: string) {
  const { supabase } = await requireMember();

  const { data, error } = await supabase.from("visits").delete().eq("id", id).select("id");
  if (error || !data?.length) throw new Error("Could not delete this entry");

  revalidatePath("/log-book");
  redirect("/log-book");
}
