"use client";

import { useFormStatus } from "react-dom";

export default function MoveButton({ label, title }: { label: string; title: string }) {
  const { pending } = useFormStatus();

  return (
    <button
      type="submit"
      disabled={pending}
      aria-label={`Move ${title} to ${label}`}
      className="rounded-md border border-gray-300 px-2 py-1 font-medium text-ranch-brown hover:border-ranch-green hover:text-ranch-green disabled:opacity-60"
    >
      {pending ? "Moving..." : label}
    </button>
  );
}
