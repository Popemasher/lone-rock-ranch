import { requireAdmin } from "@/lib/auth";
import type { BudgetItem } from "@/lib/budget";
import { currentYear, readYear } from "@/lib/finances";
import BudgetForm from "@/components/BudgetForm";

export default async function EditBudgetPage({
  searchParams,
}: {
  searchParams: Promise<{ year?: string | string[] }>;
}) {
  const { supabase } = await requireAdmin();
  const year = readYear((await searchParams).year) ?? currentYear();

  const load = async (y: number) => {
    const { data, error } = await supabase
      .from("budget_items")
      .select("*")
      .eq("year", y)
      .order("category", { ascending: true })
      .returns<BudgetItem[]>();
    if (error) throw new Error("Could not load the budget");
    return data;
  };
  const items = await load(year);
  // A new year starts from last year's lines, which aren't saved until Save.
  const copied = items.length ? [] : await load(year - 1);

  return (
    <div className="mx-auto max-w-xl px-4 py-6">
      <h1 className="text-2xl font-bold text-ranch-green">{year} budget</h1>
      <p className="my-3 text-sm text-gray-600">
        {copied.length > 0 &&
          `These lines are copied from ${year - 1}. Change what you need, then save. `}
        To remove a line, empty both of its boxes. If Xero is connected, categories with spending
        come back at the next update, and amounts from a Xero budget replace the ones typed here.
      </p>
      <BudgetForm
        key={year}
        year={year}
        lines={
          items.length
            ? items.map((i) => ({ id: i.id, category: i.category, amount: String(i.amount) }))
            : copied.map((i) => ({ id: null, category: i.category, amount: String(i.amount) }))
        }
      />
    </div>
  );
}
