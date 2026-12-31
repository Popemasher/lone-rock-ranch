import type { requireMember } from "@/lib/auth";

type Supabase = Awaited<ReturnType<typeof requireMember>>["supabase"];

export type RanchAccount = {
  id: string;
  name: string;
  balance: number | null;
  as_of: string | null;
  position: number;
  // Set when Xero keeps this balance up to date.
  xero_account_id?: string | null;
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

export type SpendingTotal = { budget_item_id: string | null; spent: number };

// The budget and what was spent in each category, which every primary member may see.
export async function loadBudget(supabase: Supabase, year: number) {
  const [items, typed, xero] = await Promise.all([
    supabase
      .from("budget_items")
      .select("*")
      .eq("year", year)
      .order("category", { ascending: true })
      .returns<BudgetItem[]>(),
    supabase.rpc("spending_totals", { p_year: year }).returns<SpendingTotal[]>(),
    supabase
      .from("xero_spending")
      .select("budget_item_id, spent:amount")
      .eq("year", year)
      .returns<SpendingTotal[]>(),
  ]);
  // PGRST205: the Xero tables aren't set up, so all spending is typed in.
  const xeroError = xero.error?.code === "PGRST205" ? null : xero.error;
  // Once Xero has spending for a year, typed-in spending no longer counts, or
  // the same money would be counted twice.
  const fromXero = Boolean(xero.data?.length);
  return {
    error: items.error || typed.error || xeroError,
    items: items.data ?? [],
    totals: ((fromXero ? xero.data : typed.data) ?? []) as SpendingTotal[],
    fromXero,
  };
}

// The database sends at most 1,000 rows at a time, so ask until none are left.
const PAGE = 1000;

// Individual expenses. The database returns these only to admins.
export async function loadExpenses(supabase: Supabase, year: number): Promise<Expense[]> {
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
    if (error) throw new Error("Could not load the expenses");
    expenses.push(...data);
    if (data.length < PAGE) return expenses;
  }
}

// Adds in whole cents, so that long lists don't pick up rounding errors.
export function sum(amounts: number[]): number {
  return amounts.reduce((total, amount) => total + Math.round(amount * 100), 0) / 100;
}
