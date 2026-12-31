"use server";

import { revalidatePath } from "next/cache";
import { requireAdmin } from "@/lib/auth";
import { explainXeroError, setBudget, syncXero } from "@/lib/xero";

export type XeroResult = { ok: boolean; message: string } | null;

async function update(): Promise<XeroResult> {
  try {
    await syncXero();
    return { ok: true, message: "Updated from Xero just now." };
  } catch (error) {
    console.error(error);
    return { ok: false, message: explainXeroError(error) };
  } finally {
    revalidatePath("/finances", "layout");
    revalidatePath("/admin/xero");
  }
}

export async function updateNow(): Promise<XeroResult> {
  await requireAdmin();
  return update();
}

// Saves where each figure comes from, then fetches the figures.
export async function saveXeroChoices(_: XeroResult, form: FormData): Promise<XeroResult> {
  const { supabase } = await requireAdmin();

  const choices = [...form]
    .filter(([name]) => name.startsWith("account:"))
    .map(([name, value]) => ({ id: name.slice(8), xeroId: String(value) || null }));
  const used = choices.map((c) => c.xeroId).filter(Boolean);
  if (new Set(used).size < used.length)
    return { ok: false, message: "Two ranch accounts can't use the same Xero account." };

  const failed = { ok: false, message: "These choices could not be saved. Please try again." };
  // Cleared first, so that two accounts can trade places.
  const { error } = await supabase
    .from("ranch_accounts")
    .update({ xero_account_id: null })
    .in("id", choices.map((c) => c.id));
  if (error) return failed;
  for (const { id, xeroId } of choices) {
    if (!xeroId) continue;
    const { data, error } = await supabase
      .from("ranch_accounts")
      .update({ xero_account_id: xeroId })
      .eq("id", id)
      .select("id");
    if (error || !data?.length) return failed;
  }

  try {
    await setBudget(String(form.get("budget") ?? "") || null);
  } catch (error) {
    return { ok: false, message: explainXeroError(error) };
  }
  return update();
}
