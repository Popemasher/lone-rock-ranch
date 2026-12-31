"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import { MAX_AMOUNT, MAX_EMAIL, MAX_NAME, parseNumber } from "@/lib/finances";

export type MemberFormState = { error: string; values: Record<string, string> };

export type AmountsFormState = {
  error: string;
  saved: boolean;
  // What was typed, by field name. Null until the form has been sent once.
  values: Record<string, string> | null;
};

export async function saveFinanceMember(
  id: string | null,
  _previous: MemberFormState,
  formData: FormData
): Promise<MemberFormState> {
  const { supabase } = await requireAdmin();

  const read = (name: string) => String(formData.get(name) ?? "").trim();
  const values = {
    full_name: read("full_name"),
    email: read("email"),
    profile_id: read("profile_id"),
  };
  const fail = (error: string) => ({ error, values });

  if (!values.full_name) return fail("Please enter a name.");
  if (values.full_name.length > MAX_NAME) return fail("The name is too long.");
  if (values.email.length > MAX_EMAIL) return fail("The email is too long.");

  const row = {
    full_name: values.full_name,
    email: values.email || null,
    profile_id: values.profile_id || null,
  };
  const { data, error } = id
    ? await supabase.from("finance_members").update(row).eq("id", id).select("id")
    : await supabase.from("finance_members").insert(row).select("id");

  // 23505: each account can open only one member's page.
  if (error?.code === "23505")
    return fail("That account is already connected to another member's page.");
  if (error) console.error(error.code);
  if (error || !data?.length) return fail("This could not be saved. Please try again.");

  revalidatePath("/finances", "layout");
  redirect(`/finances/${data[0].id}`);
}

export async function connectAccount(memberId: string, profileId: string) {
  const { supabase } = await requireAdmin();

  // Only fills an empty connection, so a stale page can't replace a newer one.
  const { data, error } = await supabase
    .from("finance_members")
    .update({ profile_id: profileId })
    .eq("id", memberId)
    .is("profile_id", null)
    .select("id");
  if (error || !data?.length) throw new Error("Could not connect this account");

  revalidatePath("/finances", "layout");
}

export async function deleteFinanceMember(id: string) {
  const { supabase } = await requireAdmin();

  const { data, error } = await supabase
    .from("finance_members")
    .delete()
    .eq("id", id)
    .select("id");
  if (error || !data?.length) throw new Error("Could not remove this member");

  revalidatePath("/finances", "layout");
  redirect("/finances");
}

export async function saveAmounts(
  year: number,
  members: { id: string; name: string }[],
  _previous: AmountsFormState,
  formData: FormData
): Promise<AmountsFormState> {
  const { supabase } = await requireAdmin();

  const values: Record<string, string> = {};
  const rows = [];
  const problems: string[] = [];

  for (const { id, name } of members) {
    const read = (field: string, decimals: number, max: number) => {
      const key = `${field}:${id}`;
      values[key] = String(formData.get(key) ?? "").trim();
      return parseNumber(values[key], decimals, max);
    };
    const row = {
      id,
      ownership_percent: read("percent", 4, 100),
      annual_contribution: read("annual", 2, MAX_AMOUNT),
      amount: read("amount", 2, MAX_AMOUNT),
    };
    if (row.ownership_percent === undefined) problems.push(`${name}'s ownership`);
    if (row.annual_contribution === undefined) problems.push(`${name}'s annual amount`);
    if (row.amount === undefined) problems.push(`${name}'s ${year} contribution`);
    rows.push(row);
  }

  if (problems.length)
    return {
      error: `Nothing was saved yet. Please check ${problems.join(", ")}. Use plain numbers: up to 4 decimals for a percentage, and 2 for dollars.`,
      saved: false,
      values,
    };

  const { error } = await supabase.rpc("save_finance_amounts", {
    p_year: year,
    p_rows: rows,
  });
  if (error) {
    console.error(error.code);
    return {
      error: "The amounts could not be saved. Please try again.",
      saved: false,
      values,
    };
  }

  revalidatePath("/finances", "layout");
  return { error: "", saved: true, values };
}
