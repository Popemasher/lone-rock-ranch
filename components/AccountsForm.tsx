"use client";

import { useState, useTransition } from "react";
import { saveAccounts } from "@/app/finances/budget-actions";
import { MAX_ACCOUNT_NAME, type RanchAccount } from "@/lib/budget";
import SaveBar from "@/components/SaveBar";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function AccountsForm({
  accounts,
  today,
}: {
  accounts: RanchAccount[];
  today: string;
}) {
  // Xero keeps the others up to date.
  const [rows, setRows] = useState(
    accounts.filter((a) => !a.xero_account_id).map((a) => ({
      id: a.id,
      name: a.name,
      balance: String(a.balance ?? ""),
      as_of: a.as_of ?? today,
    }))
  );
  const [error, setError] = useState("");
  const [saving, startSaving] = useTransition();

  const change = (index: number, values: Partial<(typeof rows)[number]>) =>
    setRows(rows.map((row, i) => (i === index ? { ...row, ...values } : row)));

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        startSaving(async () => setError((await saveAccounts(rows))?.error ?? ""));
      }}
      className="rounded-2xl bg-white p-5 shadow"
    >
      <div className="flex flex-col gap-4 divide-y divide-gray-200 sm:gap-2 sm:divide-y-0">
        {rows.map((row, i) => (
          <div key={row.id} className="grid gap-3 pt-3 first:pt-0 sm:grid-cols-3 sm:pt-0">
            <label className="text-sm font-medium">
              Account
              <input
                required
                maxLength={MAX_ACCOUNT_NAME}
                value={row.name}
                onChange={(e) => change(i, { name: e.target.value })}
                className={inputClass}
              />
            </label>
            <label className="text-sm font-medium">
              Balance $
              <input
                inputMode="decimal"
                autoComplete="off"
                value={row.balance}
                // A new balance is most likely today's.
                onChange={(e) => change(i, { balance: e.target.value, as_of: today })}
                className={inputClass}
              />
            </label>
            <label className="text-sm font-medium">
              As of
              <input
                type="date"
                value={row.as_of}
                onChange={(e) => change(i, { as_of: e.target.value })}
                className={inputClass}
              />
            </label>
          </div>
        ))}
      </div>
      <SaveBar saving={saving} error={error} cancelHref="/finances" />
    </form>
  );
}
