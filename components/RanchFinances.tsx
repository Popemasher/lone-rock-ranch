import Link from "next/link";
import type { requireMember } from "@/lib/auth";
import { loadBudget, sum, type RanchAccount } from "@/lib/budget";
import { formatDay } from "@/lib/calendar/dates";
import { currentYear, formatMoney } from "@/lib/finances";

// The part of the finances page that every approved member sees: the ranch's
// account balances and a summary of this year's budget.
export default async function RanchFinances({
  supabase,
  isAdmin,
}: Pick<Awaited<ReturnType<typeof requireMember>>, "supabase" | "isAdmin">) {
  const year = currentYear();
  const [accounts, budget] = await Promise.all([
    supabase
      .from("ranch_accounts")
      .select("*")
      .order("position", { ascending: true })
      .returns<RanchAccount[]>(),
    loadBudget(supabase, year),
  ]);

  const error = accounts.error || budget.error;
  if (error) {
    // PGRST205 and PGRST202: the database doesn't have the tables or the totals yet.
    const notSetUp = error.code === "PGRST205" || error.code === "PGRST202";
    return (
      <p role="alert" className="mb-4 rounded-2xl bg-white p-5 text-sm text-red-600 shadow">
        {notSetUp
          ? "The account balances and budget aren't set up yet."
          : "The account balances and budget could not be loaded. Please try again later."}
        {notSetUp && isAdmin && " They still need their one-time database step in Supabase."}
      </p>
    );
  }

  const budgeted = sum(budget.items.map((item) => item.amount));
  const spent = sum(budget.totals.map((t) => t.spent));

  return (
    <>
      <section className="mb-4 rounded-2xl bg-white p-5 shadow">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-bold text-ranch-brown">Ranch accounts</h2>
          {isAdmin && (
            <div className="flex gap-4 text-sm text-gray-500 underline">
              <Link href="/finances/accounts">Update balances</Link>
              <Link href="/admin/xero">Xero</Link>
            </div>
          )}
        </div>
        <Figures
          figures={accounts.data!.map((a) => ({
            label: a.name,
            amount: a.balance,
            note:
              a.as_of &&
              `As of ${formatDay(a.as_of, { month: "short", day: "numeric", year: "numeric" })}`,
          }))}
        />
      </section>

      <section className="mb-4 rounded-2xl bg-white p-5 shadow">
        <h2 className="mb-3 font-bold text-ranch-brown">{year} budget</h2>
        <Figures
          figures={[
            { label: "Budget", amount: budget.items.length ? budgeted : null },
            { label: "Spent so far", amount: spent },
            {
              label: "Left",
              amount: budget.items.length ? sum([budgeted, -spent]) : null,
            },
          ]}
        />
        <Link
          href="/finances/budget"
          className="mt-3 inline-block rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
        >
          See the budget and spending
        </Link>
      </section>
    </>
  );
}

function Figures({
  figures,
}: {
  figures: { label: string; amount: number | null; note?: string | null }[];
}) {
  return (
    <dl className="grid gap-x-4 gap-y-3 sm:grid-cols-3">
      {figures.map(({ label, amount, note }) => (
        <div key={label}>
          <dt className="text-sm text-gray-500">{label}</dt>
          <dd
            className={`text-xl font-bold tabular-nums ${
              amount == null
                ? "text-gray-400"
                : amount < 0
                  ? "text-red-600"
                  : "text-ranch-brown"
            }`}
          >
            {formatMoney(amount)}
          </dd>
          {note && <dd className="text-xs text-gray-500">{note}</dd>}
        </div>
      ))}
    </dl>
  );
}
