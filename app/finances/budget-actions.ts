"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import {
  MAX_ACCOUNT_NAME,
  MAX_BALANCE,
  MAX_CATEGORY,
  MAX_DESCRIPTION,
} from "@/lib/budget";
import { isDay } from "@/lib/calendar/dates";
import { MAX_AMOUNT, parseNumber, parseSigned } from "@/lib/finances";

export type SaveResult = { error: string };

export type AccountRow = { id: string; name: string; balance: string; as_of: string };

export async function saveAccounts(rows: AccountRow[]): Promise<SaveResult> {
  const { supabase } = await requireAdmin();

  const updates = [];
  for (const row of rows) {
    const name = row.name.trim();
    const balance = parseSigned(row.balance, 2, MAX_BALANCE);
    if (!name || name.length > MAX_ACCOUNT_NAME)
      return { error: "Please give each account a name." };
    if (balance === undefined)
      return { error: `Please check the balance for ${name}. Use a plain dollar amount.` };
    if (balance !== null && !isDay(row.as_of))
      return { error: `Please enter the date of the balance for ${name}.` };
    updates.push({ id: row.id, name, balance, as_of: balance === null ? null : row.as_of });
  }

  for (const { id, ...values } of updates) {
    const { data, error } = await supabase
      .from("ranch_accounts")
      .update(values)
      .eq("id", id)
      .select("id");
    if (error || !data?.length)
      return { error: `${values.name} could not be saved. Please try again.` };
  }

  revalidatePath("/finances", "layout");
  redirect("/finances");
}

export type BudgetRow = { id: string | null; category: string; amount: string };

export async function saveBudget(year: number, rows: BudgetRow[]): Promise<SaveResult> {
  const { supabase } = await requireAdmin();

  const cleaned = [];
  const seen = new Set<string>();
  for (const row of rows) {
    const category = row.category.trim();
    const amount = parseNumber(row.amount, 2, MAX_AMOUNT);
    if (!category && amount === null) {
      // An emptied line is removed. An empty new line is ignored.
      if (row.id) cleaned.push({ id: row.id, category: null, amount: null });
      continue;
    }
    if (!category) return { error: "One of the amounts has no category next to it." };
    if (category.length > MAX_CATEGORY) return { error: "One of the categories is too long." };
    if (amount == null)
      return { error: `Please check the amount for ${category}. Use a plain dollar amount.` };
    if (seen.has(category.toLowerCase()))
      return { error: `${category} is in the list twice. Please combine the two lines.` };
    seen.add(category.toLowerCase());
    cleaned.push({ id: row.id, category, amount });
  }

  const { error } = await supabase.rpc("save_budget", { p_year: year, p_rows: cleaned });
  // 23503: spending still points at a removed line.
  if (error?.code === "23503")
    return {
      error:
        "Nothing was saved. A category you removed still has spending in it. Move that spending to another category first.",
    };
  if (error) {
    console.error(error.code);
    return { error: "The budget could not be saved. Please try again." };
  }

  revalidatePath("/finances", "layout");
  redirect(`/finances/budget?year=${year}`);
}

export type ExpenseValues = {
  spent_on: string;
  description: string;
  amount: string;
  budget_item_id: string;
};

export async function saveExpense(
  id: string | null,
  values: ExpenseValues
): Promise<SaveResult> {
  const { supabase } = await requireAdmin();

  const description = values.description.trim();
  const amount = parseSigned(values.amount, 2, MAX_AMOUNT);
  if (!isDay(values.spent_on)) return { error: "Please enter the date." };
  if (!description) return { error: "Please say what the money was spent on." };
  if (description.length > MAX_DESCRIPTION) return { error: "The description is too long." };
  if (!amount) return { error: "Please check the amount. Use a plain dollar amount." };

  const row = {
    spent_on: values.spent_on,
    description,
    amount,
    budget_item_id: values.budget_item_id || null,
  };
  const { data, error } = id
    ? await supabase.from("expenses").update(row).eq("id", id).select("id")
    : await supabase.from("expenses").insert(row).select("id");
  if (error) console.error(error.code);
  if (error || !data?.length) return { error: "This could not be saved. Please try again." };

  revalidatePath("/finances", "layout");
  redirect(`/finances/budget?year=${values.spent_on.slice(0, 4)}`);
}

export async function deleteExpense(id: string, year: number) {
  const { supabase } = await requireAdmin();

  const { data, error } = await supabase.from("expenses").delete().eq("id", id).select("id");
  if (error || !data?.length) throw new Error("Could not delete this spending");

  revalidatePath("/finances", "layout");
  redirect(`/finances/budget?year=${year}`);
}
