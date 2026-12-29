"use client";

import { useActionState } from "react";
import Link from "next/link";
import { saveContact, type FormState } from "@/app/directory/actions";
import { CONTACT_FIELDS, type Contact } from "@/lib/contacts";

export default function ContactForm({ contact }: { contact?: Contact }) {
  const initial: FormState = {
    error: "",
    values: Object.fromEntries(
      CONTACT_FIELDS.map((f) => [f.name, contact?.[f.name] ?? ""])
    ),
  };
  const [state, formAction, saving] = useActionState(
    saveContact.bind(null, contact?.id ?? null),
    initial
  );

  const inputClass =
    "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

  return (
    <form action={formAction} className="flex flex-col gap-4">
      {CONTACT_FIELDS.map((f) => (
        <label key={f.name} className="text-sm font-medium">
          {f.label}
          {f.type === "textarea" ? (
            <textarea
              name={f.name}
              rows={3}
              maxLength={f.max}
              defaultValue={state.values[f.name]}
              className={inputClass}
            />
          ) : (
            <input
              name={f.name}
              type={f.type}
              maxLength={f.max}
              required={f.name === "full_name"}
              autoComplete="off"
              defaultValue={state.values[f.name]}
              className={inputClass}
            />
          )}
        </label>
      ))}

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
        <Link href="/directory" className="text-sm text-gray-500 underline">
          Cancel
        </Link>
      </div>
    </form>
  );
}
