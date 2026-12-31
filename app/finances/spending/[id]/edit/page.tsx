import { notFound } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import type { BudgetItem, Expense } from "@/lib/budget";
import { toLocal } from "@/lib/calendar/dates";
import { formatMoney } from "@/lib/finances";
import ExpenseForm from "@/components/ExpenseForm";
import { deleteExpense } from "../../../budget-actions";

export default async function EditExpensePage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase } = await requireAdmin();

  const { data: expense } = await supabase
    .from("expenses")
    .select("*")
    .eq("id", id)
    .maybeSingle<Expense>();
  if (!expense) notFound();

  const { data: items, error } = await supabase
    .from("budget_items")
    .select("*")
    .order("category", { ascending: true })
    .returns<BudgetItem[]>();
  // Without the categories, saving would drop the one already chosen.
  if (error) throw new Error("Could not load the budget");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit spending</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <ExpenseForm expense={expense} items={items} today={toLocal(new Date()).day} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this spending</summary>
        <form action={deleteExpense.bind(null, expense.id, expense.year)} className="mt-3">
          <p className="mb-3 break-words">
            This permanently removes “{expense.description}” ({formatMoney(expense.amount)}).
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
