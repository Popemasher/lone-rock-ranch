"use client";

import { useState, useTransition } from "react";
import { saveExpense } from "@/app/finances/budget-actions";
import { MAX_DESCRIPTION, type BudgetItem, type Expense } from "@/lib/budget";
import SaveBar from "@/components/SaveBar";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function ExpenseForm({
  expense,
  items,
  today,
}: {
  expense?: Expense;
  items: BudgetItem[];
  today: string;
}) {
  const [values, setValues] = useState({
    spent_on: expense?.spent_on ?? today,
    description: expense?.description ?? "",
    amount: String(expense?.amount ?? ""),
    budget_item_id: expense?.budget_item_id ?? "",
  });
  const [error, setError] = useState("");
  const [saving, startSaving] = useTransition();

  const year = values.spent_on.slice(0, 4);
  const choices = items.filter((item) => String(item.year) === year);
  // A new date can move the spending to a year with other categories.
  const chosen = choices.some((item) => item.id === values.budget_item_id)
    ? values.budget_item_id
    : "";

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        startSaving(async () =>
          setError(
            (await saveExpense(expense?.id ?? null, { ...values, budget_item_id: chosen }))
              ?.error ?? ""
          )
        );
      }}
      className="flex flex-col gap-4"
    >
      <label className="text-sm font-medium">
        Date
        <input
          type="date"
          required
          value={values.spent_on}
          onChange={(e) => setValues({ ...values, spent_on: e.target.value })}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        What it was for
        <input
          required
          maxLength={MAX_DESCRIPTION}
          value={values.description}
          onChange={(e) => setValues({ ...values, description: e.target.value })}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        Amount $
        <span className="block text-xs font-normal text-gray-500">
          For a refund, put a minus sign in front.
        </span>
        <input
          required
          inputMode="text"
          autoComplete="off"
          value={values.amount}
          onChange={(e) => setValues({ ...values, amount: e.target.value })}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        Budget category
        <select
          value={chosen}
          onChange={(e) => setValues({ ...values, budget_item_id: e.target.value })}
          className={inputClass}
        >
          <option value="">Not in the budget</option>
          {choices.map((item) => (
            <option key={item.id} value={item.id}>{item.category}</option>
          ))}
        </select>
      </label>
      <SaveBar
        saving={saving}
        error={error}
        cancelHref={`/finances/budget${expense ? `?year=${expense.year}` : ""}`}
      />
    </form>
  );
}
