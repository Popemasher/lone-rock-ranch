import Link from "next/link";
import { requireAdmin } from "@/lib/auth";
import {
  currentYear,
  readYear,
  sortByFamily,
  type Contribution,
  type FinanceMember,
} from "@/lib/finances";
import { addNames } from "@/lib/finance-names";
import AmountsForm from "@/components/AmountsForm";

export default async function AmountsPage({
  searchParams,
}: {
  searchParams: Promise<{ year?: string | string[] }>;
}) {
  const { supabase } = await requireAdmin();
  const year = readYear((await searchParams).year) ?? currentYear();

  const [members, contributions] = await Promise.all([
    supabase.from("finance_members").select("*").returns<FinanceMember[]>(),
    supabase
      .from("finance_contributions")
      .select("*")
      .eq("year", year)
      .returns<Contribution[]>(),
  ]);
  // Showing empty boxes after a failed load could lead to saving over real amounts.
  const failed = members.error || contributions.error;

  return (
    <div className="mx-auto max-w-3xl px-4 py-6">
      <h1 className="text-2xl font-bold text-ranch-green">Enter {year} amounts</h1>
      <Link href={`/finances?year=${year}`} className="text-sm text-gray-500 underline">
        Back to finances
      </Link>
      <p className="my-3 text-sm text-gray-600">
        Ownership and annual amount are each member&apos;s current figures. The last column
        is what they contributed in {year}. Leave a box blank if you don&apos;t know it yet.
      </p>
      {failed ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          The amounts could not be loaded. Please try again later.
        </p>
      ) : (
        <AmountsForm
          key={year}
          year={year}
          members={sortByFamily(await addNames(supabase, members.data))}
          contributions={contributions.data}
        />
      )}
    </div>
  );
}
