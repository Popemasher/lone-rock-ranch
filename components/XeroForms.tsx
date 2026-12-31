"use client";

import { useActionState } from "react";
import { saveXeroChoices, updateNow, type XeroResult } from "@/app/admin/xero/actions";

const buttonClass =
  "rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800 disabled:opacity-60";
const selectClass =
  "mt-1 block w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-base font-normal outline-none focus:border-ranch-green";

type Choice = { id: string; name: string };

function Result({ result }: { result: XeroResult }) {
  return (
    result && (
      <p role="status" className={result.ok ? "text-ranch-green" : "text-red-600"}>
        {result.message}
      </p>
    )
  );
}

export function XeroUpdateButton() {
  const [result, update, updating] = useActionState<XeroResult>(updateNow, null);
  return (
    <form action={update} className="flex flex-col items-start gap-2">
      <button disabled={updating} className={buttonClass}>
        {updating ? "Updating..." : "Update now"}
      </button>
      {!updating && <Result result={result} />}
    </form>
  );
}

export function XeroChoices({
  ranchAccounts,
  xeroAccounts,
  budgets,
  budgetId,
}: {
  ranchAccounts: (Choice & { xeroId: string | null })[];
  xeroAccounts: Choice[];
  budgets: Choice[];
  budgetId: string | null;
}) {
  const [result, save, saving] = useActionState<XeroResult, FormData>(saveXeroChoices, null);
  return (
    <form action={save} className="flex flex-col items-stretch gap-4">
      {ranchAccounts.map((account) => (
        <label key={account.id} className="font-medium">
          {account.name}
          <select
            // Starts over with the saved choice after each save.
            key={String(account.xeroId)}
            name={`account:${account.id}`}
            defaultValue={account.xeroId ?? ""}
            className={selectClass}
          >
            <option value="">Typed in by hand</option>
            {xeroAccounts.map((x) => (
              <option key={x.id} value={x.id}>
                Xero: {x.name}
              </option>
            ))}
          </select>
        </label>
      ))}
      <label className="font-medium">
        Yearly budget
        <select
          key={String(budgetId)}
          name="budget"
          defaultValue={budgetId ?? ""}
          className={selectClass}
        >
          <option value="">Typed in by hand</option>
          {budgets.map((b) => (
            <option key={b.id} value={b.id}>
              Xero: {b.name}
            </option>
          ))}
        </select>
      </label>
      <div className="flex flex-col items-start gap-2">
        <button disabled={saving} className={buttonClass}>
          {saving ? "Saving and updating..." : "Save and update"}
        </button>
        {!saving && <Result result={result} />}
      </div>
    </form>
  );
}
