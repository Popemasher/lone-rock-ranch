"use client";

import { useState, useTransition, type FormEvent } from "react";
import { saveAmounts } from "@/app/finances/actions";
import type { Contribution, NamedMember } from "@/lib/finances";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-base tabular-nums outline-none focus:border-ranch-green";

// Lets an admin enter one member's figures on that member's own page.
export default function MemberNumbersForm({
  member,
  contributions,
  thisYear,
}: {
  member: NamedMember;
  contributions: Contribution[];
  thisYear: number;
}) {
  const stored = (year: number) =>
    String(contributions.find((c) => c.year === year)?.amount ?? "");

  const [year, setYear] = useState(thisYear);
  const [percent, setPercent] = useState(String(member.ownership_percent ?? ""));
  const [annual, setAnnual] = useState(String(member.annual_contribution ?? ""));
  const [amount, setAmount] = useState(stored(thisYear));
  const [result, setResult] = useState({ error: "", saved: false });
  const [saving, startSaving] = useTransition();

  // Next year back to 30 years ago, and any older year already entered.
  const years = [
    ...new Set([
      ...Array.from({ length: 32 }, (_, i) => thisYear + 1 - i),
      ...contributions.map((c) => c.year),
    ]),
  ].sort((a, b) => b - a);

  const change = (set: (value: string) => void) => (value: string) => {
    set(value);
    setResult({ error: "", saved: false });
  };

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData();
    data.set(`percent:${member.id}`, percent);
    data.set(`annual:${member.id}`, annual);
    data.set(`amount:${member.id}`, amount);
    startSaving(async () => {
      try {
        const { error, saved } = await saveAmounts(
          year,
          [{ id: member.id, name: member.name }],
          { error: "", saved: false, values: null },
          data
        );
        setResult({ error, saved });
      } catch {
        setResult({ error: "The numbers could not be saved. Please try again.", saved: false });
      }
    });
  }

  const box = (label: string, value: string, set: (value: string) => void) => (
    <label className="text-sm font-medium">
      {label}
      <input
        inputMode="decimal"
        autoComplete="off"
        disabled={saving}
        value={value}
        onChange={(event) => change(set)(event.target.value)}
        className={inputClass}
      />
    </label>
  );

  return (
    <form onSubmit={handleSubmit} className="mt-4 rounded-2xl bg-white p-5 shadow">
      <h2 className="font-bold text-ranch-brown">Enter numbers</h2>
      <p className="mb-3 text-sm text-gray-500">
        Only administrators see this box. Choose a year to add or correct it. Leaving its
        amount blank removes that year.
      </p>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {box("Ownership %", percent, setPercent)}
        {box("Annual contribution $", annual, setAnnual)}
        <label className="text-sm font-medium">
          Year
          <select
            disabled={saving}
            value={year}
            onChange={(event) => {
              const next = Number(event.target.value);
              setYear(next);
              change(setAmount)(stored(next));
            }}
            className={inputClass}
          >
            {years.map((y) => (
              <option key={y} value={y}>{y}</option>
            ))}
          </select>
        </label>
        {box(`Contributed in ${year} $`, amount, setAmount)}
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-4">
        <button
          type="submit"
          disabled={saving}
          className="rounded-lg bg-ranch-green px-4 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
        >
          {saving ? "Saving..." : "Save"}
        </button>
        {!saving && result.saved && (
          <p role="status" className="text-sm font-semibold text-ranch-green">Saved.</p>
        )}
        {!saving && result.error && (
          <p role="alert" className="text-sm text-red-600">{result.error}</p>
        )}
      </div>
    </form>
  );
}
