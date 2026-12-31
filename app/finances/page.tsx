import Link from "next/link";
import { requireMember } from "@/lib/auth";
import {
  currentYear,
  formatMoney,
  formatPercent,
  readYear,
  sortByFamily,
  type Account,
  type Contribution,
  type FinanceMember,
  type NamedMember,
} from "@/lib/finances";
import { addNames } from "@/lib/finance-names";
import LogoutButton from "@/components/LogoutButton";
import RanchFinances from "@/components/RanchFinances";
import PhotoBackground from "@/components/PhotoBackground";
import { connectAccount } from "./actions";

export default async function FinancesPage({
  searchParams,
}: {
  searchParams: Promise<{ year?: string | string[] }>;
}) {
  const { supabase, userId, isAdmin } = await requireMember();
  const year = readYear((await searchParams).year) ?? currentYear();

  // The database returns every member to admins, and only their own to others.
  const { data, error } = await supabase
    .from("finance_members")
    .select("*")
    .returns<FinanceMember[]>();
  const members = sortByFamily(await addNames(supabase, data ?? []));
  const mine = members.find((m) => m.profile_id === userId);
  const allowed = isAdmin || Boolean(mine);

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <PhotoBackground />
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-white p-5 shadow">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Finances</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <LogoutButton />
      </div>

      {allowed && <RanchFinances supabase={supabase} isAdmin={isAdmin} />}

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "The private member pages aren't set up yet."
            : "The private member pages could not be loaded. Please try again later."}
          {notSetUp && isAdmin && " They still need their one-time database step in Supabase."}
        </p>
      ) : !allowed ? (
        <p className="rounded-2xl bg-white p-6 text-sm shadow">
          Only the ranch&apos;s primary members can see the finances. If you are one of them,
          please ask the ranch administrator to connect your account.
        </p>
      ) : (
        <>
          <section className="rounded-2xl bg-white p-5 shadow">
            <h2 className="font-bold text-ranch-brown">Your page</h2>
            <p className="mt-1 text-sm text-gray-600">
              Each primary member has a private page with their share of the ranch, their
              annual contribution, and what they have contributed each year. Your own
              sign-in opens it. Only you and the site&apos;s administrators can see it.
            </p>
            {mine ? (
              <Link
                href={`/finances/${mine.id}`}
                className="mt-3 inline-block rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
              >
                Open my page
              </Link>
            ) : (
              <p className="mt-3 text-sm font-medium text-ranch-brown">
                Your account isn&apos;t connected to a member yet. Connect it in the list
                below.
              </p>
            )}
          </section>
          {isAdmin && <AllMembers supabase={supabase} members={members} year={year} />}
        </>
      )}
    </div>
  );
}

async function AllMembers({
  supabase,
  members,
  year,
}: {
  supabase: Awaited<ReturnType<typeof requireMember>>["supabase"];
  members: NamedMember[];
  year: number;
}) {
  const [contributions, accounts] = await Promise.all([
    supabase
      .from("finance_contributions")
      .select("*")
      .eq("year", year)
      .returns<Contribution[]>(),
    supabase
      .from("profiles")
      .select("id, full_name, email")
      .eq("status", "approved")
      .returns<Account[]>(),
  ]);

  if (contributions.error || accounts.error)
    return (
      <p role="alert" className="mt-4 rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
        The list of members could not be loaded. Please try again later.
      </p>
    );

  const amounts = new Map(contributions.data.map((c) => [c.member_id, c.amount]));
  const connected = new Set(members.map((m) => m.profile_id));
  const accountById = new Map(accounts.data.map((a) => [a.id, a]));
  const matchFor = (member: FinanceMember) =>
    accounts.data.find(
      (a) =>
        !connected.has(a.id) &&
        member.email &&
        a.email.toLowerCase() === member.email.trim().toLowerCase()
    );
  const total = (values: (number | null | undefined)[]) =>
    values.reduce<number>((sum, value) => sum + (value ?? 0), 0);

  return (
    <section className="mt-4 rounded-2xl bg-white p-5 shadow">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-bold text-ranch-brown">
            All members{" "}
            <span className="text-sm font-normal text-gray-500">{members.length}</span>
          </h2>
          <p className="text-sm text-gray-500">Only administrators see this list.</p>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-sm">
          <Link href="/finances/new" className="text-gray-500 underline">
            Add a member
          </Link>
          <Link
            href={`/finances/amounts?year=${year}`}
            className="rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
          >
            Enter {year} amounts
          </Link>
        </div>
      </div>

      <nav aria-label="Year" className="mb-2 flex items-center gap-3 text-sm">
        <Link href={`/finances?year=${year - 1}`} className="text-gray-500 underline">
          {year - 1}
        </Link>
        <span className="font-bold text-ranch-green">{year}</span>
        <Link href={`/finances?year=${year + 1}`} className="text-gray-500 underline">
          {year + 1}
        </Link>
      </nav>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-gray-300 text-xs text-gray-500">
            <tr>
              <th scope="col" className="py-1.5 pr-3 font-medium">Member</th>
              <th scope="col" className="px-3 py-1.5 text-right font-medium">Ownership</th>
              <th scope="col" className="px-3 py-1.5 text-right font-medium">Annual amount</th>
              <th scope="col" className="whitespace-nowrap px-3 py-1.5 text-right font-medium">
                Contributed {year}
              </th>
              <th scope="col" className="py-1.5 pl-3 font-medium">Account</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200">
            {members.map((member) => {
              const match = member.profile_id ? undefined : matchFor(member);
              return (
                <tr key={member.id}>
                  <th scope="row" className="py-1.5 pr-3 font-semibold">
                    <Link
                      href={`/finances/${member.id}`}
                      className="text-ranch-green underline"
                    >
                      {member.name}
                    </Link>
                  </th>
                  <Cell text={formatPercent(member.ownership_percent)} />
                  <Cell text={formatMoney(member.annual_contribution)} />
                  <Cell text={formatMoney(amounts.get(member.id))} />
                  <td className="py-1.5 pl-3 text-xs text-gray-500">
                    {member.profile_id ? (
                      accountById.get(member.profile_id)?.email ?? "Not approved"
                    ) : match ? (
                      <form action={connectAccount.bind(null, member.id, match.id)}>
                        <button className="text-left font-semibold text-ranch-green underline">
                          Connect {match.email}
                        </button>
                      </form>
                    ) : (
                      "No account yet"
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
          <tfoot className="border-t border-gray-300 font-semibold">
            <tr>
              <th scope="row" className="py-1.5 pr-3">Total</th>
              <Cell
                text={`${total(members.map((m) => m.ownership_percent)).toFixed(2)}%`}
              />
              <Cell text={formatMoney(total(members.map((m) => m.annual_contribution)))} />
              <Cell text={formatMoney(total([...amounts.values()]))} />
              <td />
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}

function Cell({ text }: { text: string }) {
  return (
    <td
      className={`whitespace-nowrap px-3 py-1.5 text-right tabular-nums ${
        text === "Not entered" ? "text-gray-400" : ""
      }`}
    >
      {text}
    </td>
  );
}
