"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { isDay, isTime } from "@/lib/calendar/dates";
import { addEvent, removeEvent } from "@/lib/calendar/google";

export type EventFormState = { error: string; values: Record<string, string> };

export async function createEvent(
  _previous: EventFormState,
  formData: FormData
): Promise<EventFormState> {
  const { supabase } = await requireMember();

  const read = (name: string) => String(formData.get(name) ?? "").trim();
  const values = {
    title: read("title"),
    firstDay: read("firstDay"),
    lastDay: read("lastDay"),
    startTime: read("startTime"),
    endTime: read("endTime"),
    notes: read("notes"),
  };
  const fail = (error: string) => ({ error, values });

  const lastDay = values.lastDay || values.firstDay;
  if (!values.title) return fail("Please enter a title.");
  if (values.title.length > 200) return fail("The title is too long.");
  if (values.notes.length > 2000) return fail("The notes are too long.");
  if (!isDay(values.firstDay)) return fail("Please choose the first day.");
  if (!isDay(lastDay)) return fail("Please choose a valid last day.");
  if (lastDay < values.firstDay) return fail("The last day is before the first day.");
  if (Boolean(values.startTime) !== Boolean(values.endTime))
    return fail("Please enter both a start and an end time, or leave both empty.");
  if (values.startTime) {
    if (!isTime(values.startTime) || !isTime(values.endTime))
      return fail("Please enter valid times.");
    if (lastDay === values.firstDay && values.endTime <= values.startTime)
      return fail("The end time must be after the start time.");
  }

  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");
  const { data: profile } = await supabase
    .from("profiles")
    .select("*")
    .eq("id", user.id)
    .single();

  try {
    await addEvent(
      { ...values, lastDay },
      { id: user.id, name: profile?.signature || profile?.full_name || "a family member" }
    );
  } catch (error) {
    console.error(error);
    return fail("The event could not be saved. Please try again.");
  }

  revalidatePath("/calendar");
  redirect(`/calendar?month=${values.firstDay.slice(0, 7)}`);
}

export async function deleteEvent(id: string, month: string) {
  const { supabase, isAdmin } = await requireMember();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  await removeEvent(id, user.id, isAdmin);

  revalidatePath("/calendar");
  redirect(`/calendar?month=${encodeURIComponent(month)}`);
}
