"use client";

import { useActionState } from "react";
import Link from "next/link";
import { saveProject, type ProjectFormState } from "@/app/projects/actions";
import {
  GROUPS,
  MAX_DETAILS,
  MAX_TIMING,
  MAX_TITLE,
  type Project,
} from "@/lib/projects";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function ProjectForm({ project }: { project?: Project }) {
  const initial: ProjectFormState = {
    error: "",
    values: {
      title: project?.title ?? "",
      status: project?.status ?? "proposed",
      timing: project?.timing ?? "",
      details: project?.details ?? "",
    },
  };
  const [state, formAction, saving] = useActionState(
    saveProject.bind(null, project?.id ?? null),
    initial
  );

  return (
    <form action={formAction} className="flex flex-col gap-4">
      <label className="text-sm font-medium">
        Project or reminder
        <input
          name="title"
          maxLength={MAX_TITLE}
          required
          defaultValue={state.values.title}
          className={inputClass}
        />
      </label>
      <fieldset>
        <legend className="text-sm font-medium">Group</legend>
        {GROUPS.map((group) => (
          <label key={group.key} className="mt-2 flex items-baseline gap-2 text-sm">
            <input
              type="radio"
              name="status"
              value={group.key}
              required
              defaultChecked={state.values.status === group.key}
              className="accent-ranch-green"
            />
            <span>
              {group.name} <span className="text-gray-500">({group.hint.toLowerCase()})</span>
            </span>
          </label>
        ))}
      </fieldset>
      <label className="text-sm font-medium">
        When (optional)
        <input
          name="timing"
          maxLength={MAX_TIMING}
          placeholder="Every fall, or Memorial Day weekend"
          defaultValue={state.values.timing}
          className={inputClass}
        />
      </label>
      <label className="text-sm font-medium">
        Details (optional)
        <textarea
          name="details"
          rows={6}
          maxLength={MAX_DETAILS}
          placeholder="What needs doing, who is helping, supplies, rough cost"
          defaultValue={state.values.details}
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
        <Link href="/projects" className="text-sm text-gray-500 underline">
          Cancel
        </Link>
      </div>
    </form>
  );
}
