"use client";

import { useActionState } from "react";
import Link from "next/link";
import { saveVisit, type VisitFormState } from "@/app/log-book/actions";
import { EARLIEST_DAY, MAX_STORY, MAX_VISITORS, type Visit } from "@/lib/visits";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function VisitForm({ visit }: { visit?: Visit }) {
  const initial: VisitFormState = {
    error: "",
    values: {
      first_day: visit?.first_day ?? "",
      last_day: visit?.last_day ?? "",
      visitors: visit?.visitors ?? "",
      story: visit?.story ?? "",
    },
  };
  const [state, formAction, saving] = useActionState(
    saveVisit.bind(null, visit?.id ?? null),
    initial
  );

  return (
    <form action={formAction} className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <label className="text-sm font-medium">
          First day
          <input
            name="first_day"
            type="date"
            min={EARLIEST_DAY}
            required
            defaultValue={state.values.first_day}
            className={inputClass}
          />
        </label>
        <label className="text-sm font-medium">
          Last day (if more than one)
          <input
            name="last_day"
            type="date"
            min={EARLIEST_DAY}
            defaultValue={state.values.last_day}
            className={inputClass}
          />
        </label>
      </div>
      <p className="text-xs text-gray-500">
        Older visits are welcome too. If you don&apos;t remember the exact dates, pick
        your best guess and say so in the story.
      </p>
      <label className="text-sm font-medium">
        Who came?
        <textarea
          name="visitors"
          rows={2}
          maxLength={MAX_VISITORS}
          required
          defaultValue={state.values.visitors}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        What did you do? What do you want to remember?
        <textarea
          name="story"
          rows={8}
          maxLength={MAX_STORY}
          required
          defaultValue={state.values.story}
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
          {saving ? "Saving..." : "Save"}
        </button>
        <Link href="/log-book" className="text-sm text-gray-500 underline">
          Cancel
        </Link>
      </div>
    </form>
  );
}
