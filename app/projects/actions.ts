"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { isGroup, MAX_DETAILS, MAX_TIMING, MAX_TITLE, type Group } from "@/lib/projects";

export type ProjectFormState = { error: string; values: Record<string, string> };

export async function saveProject(
  id: string | null,
  _previous: ProjectFormState,
  formData: FormData
): Promise<ProjectFormState> {
  const { supabase } = await requireMember();

  // Browsers send line breaks as two characters, which would count twice.
  const read = (name: string) =>
    String(formData.get(name) ?? "").replace(/\r\n/g, "\n").trim();
  const values = {
    title: read("title"),
    status: read("status"),
    timing: read("timing"),
    details: read("details"),
  };
  const fail = (error: string) => ({ error, values });

  if (!values.title) return fail("Please enter a name for the project.");
  if (values.title.length > MAX_TITLE) return fail("The name is too long.");
  if (!isGroup(values.status)) return fail("Please choose a group.");
  if (values.timing.length > MAX_TIMING) return fail("The “when” is too long.");
  if (values.details.length > MAX_DETAILS) return fail("The details are too long.");

  // The database decides who may change a project. Asking for the row back
  // shows whether it really changed one.
  const { data, error } = id
    ? await supabase.from("projects").update(values).eq("id", id).select("id")
    : await supabase.from("projects").insert(values).select("id");
  if (error) console.error(error);
  if (error || !data?.length)
    return fail("This project could not be saved. Please try again.");

  revalidatePath("/projects");
  redirect("/projects");
}

export async function moveProject(id: string, status: Group) {
  const { supabase } = await requireMember();
  if (!isGroup(status)) throw new Error("Unknown group");

  const { data, error } = await supabase
    .from("projects")
    .update({ status })
    .eq("id", id)
    .select("id");
  if (error || !data?.length) throw new Error("Could not move this project");

  revalidatePath("/projects");
}

export async function deleteProject(id: string) {
  const { supabase } = await requireMember();

  const { data, error } = await supabase.from("projects").delete().eq("id", id).select("id");
  if (error || !data?.length) throw new Error("Could not delete this project");

  revalidatePath("/projects");
  redirect("/projects");
}
