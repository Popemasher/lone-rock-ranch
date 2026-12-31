import Link from "next/link";
import { notFound } from "next/navigation";
import { requireMember } from "@/lib/auth";
import {
  currentYear,
  formatMoney,
  formatPercent,
  type Contribution,
  type FinanceMember,
} from "@/lib/finances";
import { addNames } from "@/lib/finance-names";
import LogoutButton from "@/components/LogoutButton";
import MemberNumbersForm from "@/components/MemberNumbersForm";

export default async function FinanceMemberPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase, isAdmin } = await requireMember();

  // The database returns nothing when this page belongs to someone else, so
  // other members get the same "not found" as for a page that doesn't exist.
  const { data: member } = await supabase
    .from("finance_members")
    .select("*")
    .eq("id", id)
    .maybeSingle<FinanceMember>();
  if (!member) notFound();
  const [named] = await addNames(supabase, [member]);

  const { data: contributions, error } = await supabase
    .from("finance_contributions")
    .select("*")
    .eq("member_id", member.id)
    .order("year", { ascending: false })
    .returns<Contribution[]>();

  return (
    <div className="mx-auto max-w-2xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="break-words text-2xl font-bold text-ranch-green">
            {named.name}
          </h1>
          <Link href="/finances" className="text-sm text-gray-500 underline">
            Back to finances
          </Link>
        </div>
        <LogoutButton />
      </div>

      <dl className="grid grid-cols-2 gap-4 rounded-2xl bg-white p-5 shadow">
        <div>
          <dt className="text-sm text-gray-500">Ownership</dt>
          <dd className="text-xl font-bold text-ranch-brown">
            {formatPercent(member.ownership_percent)}
          </dd>
        </div>
        <div>
          <dt className="text-sm text-gray-500">Annual contribution</dt>
          <dd className="text-xl font-bold text-ranch-brown">
            {formatMoney(member.annual_contribution)}
          </dd>
        </div>
      </dl>

      <section className="mt-4 rounded-2xl bg-white p-5 shadow">
        <h2 className="mb-2 font-bold text-ranch-brown">Contributed each year</h2>
        {error ? (
          <p role="alert" className="text-sm text-red-600">
            The contributions could not be loaded. Please try again later.
          </p>
        ) : !contributions.length ? (
          <p className="text-sm text-gray-500">Nothing recorded yet.</p>
        ) : (
          <table className="w-full text-left text-sm tabular-nums">
            <thead className="border-b border-gray-300 text-xs text-gray-500">
              <tr>
                <th scope="col" className="py-1.5 font-medium">Year</th>
                <th scope="col" className="py-1.5 text-right font-medium">Contributed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200">
              {contributions.map((c) => (
                <tr key={c.year}>
                  <th scope="row" className="py-1.5 font-normal">
                    {isAdmin ? (
                      <Link href={`/finances/amounts?year=${c.year}`} className="underline">
                        {c.year}
                      </Link>
                    ) : (
                      c.year
                    )}
                  </th>
                  <td className="py-1.5 text-right">{formatMoney(c.amount)}</td>
                </tr>
              ))}
            </tbody>
            <tfoot className="border-t border-gray-300 font-semibold">
              <tr>
                <th scope="row" className="py-1.5">Total</th>
                <td className="py-1.5 text-right">
                  {formatMoney(contributions.reduce((sum, c) => sum + c.amount, 0))}
                </td>
              </tr>
            </tfoot>
          </table>
        )}
      </section>

      {isAdmin && !error && (
        <MemberNumbersForm
          key={member.id}
          member={named}
          contributions={contributions}
          thisYear={currentYear()}
        />
      )}

      {isAdmin && (
        <p className="mt-4 flex flex-wrap gap-4 text-sm text-gray-500">
          <Link href={`/finances/amounts?year=${currentYear()}`} className="underline">
            Enter everyone&apos;s amounts
          </Link>
          <Link href={`/finances/${member.id}/edit`} className="underline">
            Change name or account
          </Link>
        </p>
      )}
    </div>
  );
}
