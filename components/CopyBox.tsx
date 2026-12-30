"use client";

import { useState } from "react";

export default function CopyBox({
  label,
  value,
  secret = false,
}: {
  label: string;
  value: string;
  secret?: boolean;
}) {
  const [copied, setCopied] = useState(false);

  return (
    <label className="block font-medium">
      {label}
      <span className="mt-1 flex gap-2">
        <input
          readOnly
          type={secret ? "password" : "text"}
          autoComplete="off"
          value={value}
          className="min-w-0 flex-1 rounded-lg border border-gray-300 px-3 py-2"
        />
        <button
          type="button"
          onClick={() =>
            navigator.clipboard.writeText(value).then(
              () => setCopied(true),
              () => setCopied(false)
            )
          }
          className="rounded-lg border border-ranch-green px-3 py-2 font-semibold text-ranch-green"
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </span>
    </label>
  );
}
