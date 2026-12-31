"use client";

import { useActionState } from "react";
import Link from "next/link";
import { saveFinanceMember, type MemberFormState } from "@/app/finances/actions";
import { MAX_EMAIL, MAX_NAME, type Account, type FinanceMember } from "@/lib/finances";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function FinanceMemberForm({
  member,
  accounts,
}: {
  member?: FinanceMember;
  accounts: Account[];
}) {
  const initial: MemberFormState = {
    error: "",
    values: {
      full_name: member?.full_name ?? "",
      email: member?.email ?? "",
      profile_id: member?.profile_id ?? "",
    },
  };
  const [state, formAction, saving] = useActionState(
    saveFinanceMember.bind(null, member?.id ?? null),
    initial
  );

  return (
    <form action={formAction} className="flex flex-col gap-4">
      <label className="text-sm font-medium">
        Full name
        <span className="block text-xs font-normal text-gray-500">
          Nicknames come from the family directory.
        </span>
        <input
          name="full_name"
          maxLength={MAX_NAME}
          required
          defaultValue={state.values.full_name}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        Email (optional)
        <input
          name="email"
          type="email"
          maxLength={MAX_EMAIL}
          defaultValue={state.values.email}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        Account that can open this page
        <select
          // A select keeps its old choice when its default changes, so redraw it.
          key={state.values.profile_id}
          name="profile_id"
          defaultValue={state.values.profile_id}
          className={inputClass}
        >
          <option value="">None yet</option>
          {accounts.map((account) => (
            <option key={account.id} value={account.id}>
              {account.full_name ? `${account.full_name} (${account.email})` : account.email}
            </option>
          ))}
        </select>
      </label>

      {state.error && (
        <p role="alert" className="text-sm text-red-600">
          {state.error}
        </p>
      )}

      <div className="flex items-center gap-4">
        <button
          type="submit"
          disabled={saving}
          className="rounded-lg bg-ranch-green px-4 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
        >
          {saving ? "Saving..." : "Save"}
        </button>
        <Link
          href={member ? `/finances/${member.id}` : "/finances"}
          className="text-sm text-gray-500 underline"
        >
          Cancel
        </Link>
      </div>
    </form>
  );
}
