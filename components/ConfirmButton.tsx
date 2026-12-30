"use client";

import { useFormStatus } from "react-dom";

export default function ConfirmButton({ label }: { label: string }) {
  const { pending } = useFormStatus();

  return (
    <button
      type="submit"
      disabled={pending}
      className="w-full rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
    >
      {pending ? "One moment..." : label}
    </button>
  );
}
