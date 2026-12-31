import type { requireMember } from "@/lib/auth";

type Supabase = Awaited<ReturnType<typeof requireMember>>["supabase"];

export type RanchAccount = {
  id: string;
  name: string;
  balance: number | null;
  as_of: string | null;
  position: number;
};

export type BudgetItem = { id: string; year: number; category: string; amount: number };

export type Expense = {
  id: string;
  spent_on: string;
  year: number;
  description: string;
  amount: number;
  budget_item_id: string | null;
};

// These limits match the checks in supabase/budget.sql.
export const MAX_ACCOUNT_NAME = 100;
export const MAX_CATEGORY = 100;
export const MAX_DESCRIPTION = 300;
export const MAX_BALANCE = 99_999_999_999;

// The database sends at most 1,000 rows at a time, so ask until none are left.
// Stopping early would make the totals wrong.
const PAGE = 1000;

export async function loadBudget(supabase: Supabase, year: number) {
  const { data: items, error } = await supabase
    .from("budget_items")
    .select("*")
    .eq("year", year)
    .order("category", { ascending: true })
    .returns<BudgetItem[]>();
  if (error) return { error, items: [], expenses: [] };

  const expenses: Expense[] = [];
  for (;;) {
    const { data, error } = await supabase
      .from("expenses")
      .select("*")
      .eq("year", year)
      .order("spent_on", { ascending: false })
      .order("id", { ascending: true })
      .range(expenses.length, expenses.length + PAGE - 1)
      .returns<Expense[]>();
    if (error) return { error, items: [], expenses: [] };
    expenses.push(...data);
    if (data.length < PAGE) return { error: null, items, expenses };
  }
}

// Adds in whole cents, so that long lists don't pick up rounding errors.
export function sum(amounts: number[]): number {
  return amounts.reduce((total, amount) => total + Math.round(amount * 100), 0) / 100;
}
