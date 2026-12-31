import { requireAdmin } from "@/lib/auth";
import type { BudgetItem } from "@/lib/budget";
import { toLocal } from "@/lib/calendar/dates";
import ExpenseForm from "@/components/ExpenseForm";

export default async function NewExpensePage() {
  const { supabase } = await requireAdmin();
  const { data: items, error } = await supabase
    .from("budget_items")
    .select("*")
    .order("category", { ascending: true })
    .returns<BudgetItem[]>();
  if (error) throw new Error("Could not load the budget");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add spending</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <ExpenseForm items={items} today={toLocal(new Date()).day} />
      </div>
    </div>
  );
}
