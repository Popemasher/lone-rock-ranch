"use client";

import { useActionState } from "react";
import Link from "next/link";
import { createEvent, type EventFormState } from "@/app/calendar/actions";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function EventForm({ day }: { day: string }) {
  const initial: EventFormState = { error: "", values: { firstDay: day } };
  const [state, formAction, saving] = useActionState(createEvent, initial);

  const field = (name: string, label: string, type: string, required = false) => (
    <label className="text-sm font-medium">
      {label}
      <input
        name={name}
        type={type}
        required={required}
        maxLength={type === "text" ? 200 : undefined}
        defaultValue={state.values[name] ?? ""}
        className={inputClass}
      />
    </label>
  );

  return (
    <form action={formAction} className="flex flex-col gap-4">
      {field("title", "What is happening?", "text", true)}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {field("firstDay", "First day", "date", true)}
        {field("lastDay", "Last day (if more than one)", "date")}
        {field("startTime", "Start time (optional)", "time")}
        {field("endTime", "End time (optional)", "time")}
      </div>
      <p className="text-xs text-gray-500">Leave the times empty for an all-day event.</p>
      <label className="text-sm font-medium">
        Notes (optional)
        <textarea
          name="notes"
          rows={3}
          maxLength={2000}
          defaultValue={state.values.notes ?? ""}
          className={inputClass}
        />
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
          {saving ? "Saving..." : "Add to calendar"}
        </button>
        <Link href="/calendar" className="text-sm text-gray-500 underline">
          Cancel
        </Link>
      </div>
    </form>
  );
}
