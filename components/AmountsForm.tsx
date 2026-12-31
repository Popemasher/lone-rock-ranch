"use client";

import { useActionState } from "react";
import { saveAmounts, type AmountsFormState } from "@/app/finances/actions";
import type { Contribution, FinanceMember } from "@/lib/finances";

export default function AmountsForm({
  year,
  members,
  contributions,
}: {
  year: number;
  members: FinanceMember[];
  contributions: Contribution[];
}) {
  const [state, formAction, saving] = useActionState<AmountsFormState, FormData>(
    saveAmounts.bind(
      null,
      year,
      members.map((m) => ({ id: m.id, name: m.full_name }))
    ),
    { error: "", saved: false, values: null }
  );

  const amounts = new Map(contributions.map((c) => [c.member_id, c.amount]));
  const box = (
    field: string,
    member: FinanceMember,
    label: string,
    stored: number | null | undefined
  ) => {
    const name = `${field}:${member.id}`;
    return (
      <td className="py-1 pl-2">
        <input
          name={name}
          aria-label={`${member.full_name}, ${label}`}
          inputMode="decimal"
          autoComplete="off"
          defaultValue={state.values?.[name] ?? stored ?? ""}
          className="w-full min-w-20 rounded border border-gray-300 px-2 py-1 text-right text-base tabular-nums outline-none focus:border-ranch-green sm:text-sm"
        />
      </td>
    );
  };

  return (
    <form action={formAction} className="rounded-2xl bg-white p-5 shadow">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-gray-500">
            <tr>
              <th scope="col" className="py-1 font-medium">Member</th>
              <th scope="col" className="py-1 pl-2 text-right font-medium">Ownership %</th>
              <th scope="col" className="py-1 pl-2 text-right font-medium">Annual amount $</th>
              <th scope="col" className="py-1 pl-2 text-right font-medium">
                Contributed {year} $
              </th>
            </tr>
          </thead>
          <tbody>
            {members.map((member) => (
              <tr key={member.id}>
                <th scope="row" className="py-1 font-medium sm:whitespace-nowrap">{member.full_name}</th>
                {box("percent", member, "ownership percentage", member.ownership_percent)}
                {box("annual", member, "annual amount", member.annual_contribution)}
                {box("amount", member, `contributed in ${year}`, amounts.get(member.id))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-4">
        <button
          type="submit"
          disabled={saving}
          className="rounded-lg bg-ranch-green px-4 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
        >
          {saving ? "Saving..." : "Save"}
        </button>
        {!saving && state.saved && (
          <p role="status" className="text-sm font-semibold text-ranch-green">Saved.</p>
        )}
        {!saving && state.error && (
          <p role="alert" className="text-sm text-red-600">{state.error}</p>
        )}
      </div>
    </form>
  );
}
