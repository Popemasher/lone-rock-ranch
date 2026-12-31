"use client";

import { useState, useTransition } from "react";
import { saveBudget, type BudgetRow } from "@/app/finances/budget-actions";
import { MAX_CATEGORY } from "@/lib/budget";
import SaveBar from "@/components/SaveBar";

const inputClass =
  "w-full rounded border border-gray-300 bg-white px-2 py-1 text-base outline-none focus:border-ranch-green sm:text-sm";

const EMPTY: BudgetRow = { id: null, category: "", amount: "" };

export default function BudgetForm({ year, lines }: { year: number; lines: BudgetRow[] }) {
  const [rows, setRows] = useState([...lines, EMPTY, EMPTY, EMPTY]);
  const [error, setError] = useState("");
  const [saving, startSaving] = useTransition();

  const change = (index: number, values: Partial<BudgetRow>) =>
    setRows(rows.map((row, i) => (i === index ? { ...row, ...values } : row)));

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        startSaving(async () => setError((await saveBudget(year, rows))?.error ?? ""));
      }}
      className="rounded-2xl bg-white p-5 shadow"
    >
      <div className="mb-1 flex gap-2 text-xs font-medium text-gray-500">
        <span className="flex-1">Category</span>
        <span className="w-32 text-right">Budget $</span>
      </div>
      <div className="flex flex-col gap-1.5">
        {rows.map((row, i) => (
          <div key={i} className="flex gap-2">
            <input
              aria-label={`Category, line ${i + 1}`}
              maxLength={MAX_CATEGORY}
              value={row.category}
              onChange={(e) => change(i, { category: e.target.value })}
              className={`${inputClass} flex-1`}
            />
            <span className="w-32 shrink-0">
              <input
                aria-label={`Budget, line ${i + 1}`}
                inputMode="decimal"
                autoComplete="off"
                value={row.amount}
                onChange={(e) => change(i, { amount: e.target.value })}
                className={`${inputClass} text-right tabular-nums`}
              />
            </span>
          </div>
        ))}
      </div>
      <button
        type="button"
        onClick={() => setRows([...rows, EMPTY])}
        className="mt-2 text-sm text-gray-500 underline"
      >
        Add another line
      </button>
      <SaveBar
        saving={saving}
        error={error}
        cancelHref={`/finances/budget?year=${year}`}
      />
    </form>
  );
}
