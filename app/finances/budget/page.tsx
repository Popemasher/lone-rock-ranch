import Link from "next/link";
import { redirect } from "next/navigation";
import { canViewFinances, requireMember } from "@/lib/auth";
import { loadBudget, loadExpenses, sum } from "@/lib/budget";
import { formatDay } from "@/lib/calendar/dates";
import { currentYear, formatMoney, readYear } from "@/lib/finances";
import LogoutButton from "@/components/LogoutButton";

export default async function BudgetPage({
  searchParams,
}: {
  searchParams: Promise<{ year?: string | string[] }>;
}) {
  const member = await requireMember();
  // That page explains who can see the finances.
  if (!(await canViewFinances(member))) redirect("/finances");
  const { supabase, isAdmin } = member;
  const year = readYear((await searchParams).year) ?? currentYear();
  const { items, totals, fromXero, error } = await loadBudget(supabase, year);
  // Members see only the totals. The database refuses to list expenses to them.
  const expenses = isAdmin && !error ? await loadExpenses(supabase, year) : [];

  const spentOn = (itemId: string | null) =>
    totals.find((t) => t.budget_item_id === itemId)?.spent ?? 0;
  const categories = new Map(items.map((item) => [item.id, item.category]));
  const unplanned = totals.some((t) => !t.budget_item_id);
  const budgeted = sum(items.map((item) => item.amount));
  const spent = sum(totals.map((t) => t.spent));

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">{year} budget</h1>
          <Link href="/finances" className="text-sm text-gray-500 underline">
            Back to finances
          </Link>
        </div>
        <LogoutButton />
      </div>

      <nav aria-label="Year" className="mb-3 flex items-center gap-3 text-sm">
        <Link href={`/finances/budget?year=${year - 1}`} className="text-gray-500 underline">
          {year - 1}
        </Link>
        <span className="font-bold text-ranch-green">{year}</span>
        <Link href={`/finances/budget?year=${year + 1}`} className="text-gray-500 underline">
          {year + 1}
        </Link>
      </nav>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          The budget could not be loaded. Please try again later.
        </p>
      ) : (
        <>
          <section className="rounded-2xl bg-white p-5 shadow">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
              <h2 className="font-bold text-ranch-brown">Budget and spending</h2>
              {isAdmin && (
                <Link
                  href={`/finances/budget/edit?year=${year}`}
                  className="text-sm text-gray-500 underline"
                >
                  Edit the budget
                </Link>
              )}
            </div>
            {!items.length && !unplanned ? (
              <p className="text-sm text-gray-500">Nothing entered for {year} yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-gray-300 text-xs text-gray-500">
                    <tr>
                      <th scope="col" className="py-1.5 pr-3 font-medium">Category</th>
                      <th scope="col" className="px-3 py-1.5 text-right font-medium">Budget</th>
                      <th scope="col" className="px-3 py-1.5 text-right font-medium">Spent</th>
                      <th scope="col" className="py-1.5 pl-3 text-right font-medium">Left</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-200">
                    {items.map((item) => (
                      <Row
                        key={item.id}
                        name={item.category}
                        budget={item.amount}
                        spent={spentOn(item.id)}
                      />
                    ))}
                    {unplanned && (
                      <Row name="Not in the budget" budget={0} spent={spentOn(null)} />
                    )}
                  </tbody>
                  <tfoot className="border-t border-gray-300 font-semibold">
                    <Row name="Total" budget={budgeted} spent={spent} />
                  </tfoot>
                </table>
              </div>
            )}
          </section>

          {isAdmin && (
            <section className="mt-4 rounded-2xl bg-white p-5 shadow">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-bold text-ranch-brown">
                  What the money was spent on{" "}
                  <span className="text-sm font-normal text-gray-500">{expenses.length}</span>
                </h2>
                {!fromXero && (
                  <Link
                    href="/finances/spending/new"
                    className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
                  >
                    Add spending
                  </Link>
                )}
              </div>
              <p className="mb-2 text-sm text-gray-500">
                {fromXero
                  ? "The totals above come from Xero, where you can see each expense. Anything listed here was typed in earlier and isn't counted."
                  : "Only administrators see this list. Members see the totals by category above."}
              </p>
              {!expenses.length ? (
                <p className="text-sm text-gray-500">No spending entered for {year} yet.</p>
              ) : (
                <ul className="divide-y divide-gray-200 text-sm">
                  {expenses.map((e) => (
                    <li key={e.id} className="flex items-baseline gap-3 py-1.5">
                      <span className="w-14 shrink-0 text-gray-500">
                        {formatDay(e.spent_on, { month: "short", day: "numeric" })}
                      </span>
                      <span className="min-w-0 flex-1 break-words">
                        {e.description}{" "}
                        <span className="text-xs text-gray-500">
                          {(e.budget_item_id && categories.get(e.budget_item_id)) ||
                            "Not in the budget"}
                        </span>
                      </span>
                      <span className="tabular-nums">{formatMoney(e.amount)}</span>
                      <Link
                        href={`/finances/spending/${e.id}/edit`}
                        aria-label={`Edit ${e.description}`}
                        className="text-xs text-gray-500 underline"
                      >
                        Edit
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}

function Row({ name, budget, spent }: { name: string; budget: number; spent: number }) {
  const left = sum([budget, -spent]);
  return (
    <tr>
      <th scope="row" className="break-words py-1.5 pr-3 font-medium">{name}</th>
      <td className="px-3 py-1.5 text-right tabular-nums">{formatMoney(budget)}</td>
      <td className="px-3 py-1.5 text-right tabular-nums">{formatMoney(spent)}</td>
      <td
        className={`py-1.5 pl-3 text-right tabular-nums ${left < 0 ? "text-red-600" : ""}`}
      >
        {formatMoney(left)}
      </td>
    </tr>
  );
}
