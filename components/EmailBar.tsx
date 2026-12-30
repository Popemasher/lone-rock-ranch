"use client";

import { useState } from "react";
import { displayName, type Contact } from "@/lib/contacts";
import { addressesOf, gmailHref, mailtoHref } from "@/lib/email-links";

// Stays at the bottom of the screen while people are ticked in the directory.
export default function EmailBar({
  selected,
  onClear,
}: {
  selected: Contact[];
  onClear: () => void;
}) {
  const addresses = addressesOf(selected);
  const all = addresses.join(", ");
  const [copied, setCopied] = useState("");
  const [copyFailed, setCopyFailed] = useState(false);

  return (
    <section
      aria-label="Email the people you ticked"
      className="sticky bottom-4 mt-6 rounded-2xl border border-ranch-green bg-white p-4 text-sm shadow-lg"
    >
      <div className="flex items-start justify-between gap-3">
        <p role="status" className="font-semibold">
          {selected.length === 1 ? "1 person" : `${selected.length} people`} ticked
        </p>
        <button type="button" onClick={onClear} className="text-gray-500 underline">
          Clear
        </button>
      </div>
      <p className="mt-1 max-h-16 overflow-y-auto break-words text-gray-500">
        {selected.map(displayName).join(", ")}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <a
          href={mailtoHref(addresses)}
          className="rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
        >
          Write in my email app
        </a>
        <a
          href={gmailHref(addresses)}
          target="_blank"
          rel="noreferrer"
          className="rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
        >
          Write in Gmail
        </a>
        <button
          type="button"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(all);
              setCopied(all);
              setCopyFailed(false);
            } catch {
              setCopyFailed(true);
            }
          }}
          className="rounded-lg border border-ranch-green px-3 py-2 font-semibold text-ranch-green"
        >
          {copied === all ? "Copied" : "Copy addresses"}
        </button>
      </div>
      {copyFailed && (
        <input
          readOnly
          value={all}
          aria-label="Email addresses to copy"
          onFocus={(e) => e.currentTarget.select()}
          className="mt-2 w-full rounded-lg border border-gray-300 px-3 py-2 text-xs"
        />
      )}
      <p className="mt-2 text-xs text-gray-500">
        Everyone goes in Bcc, so they won&apos;t see each other&apos;s addresses. If you copy the
        addresses, paste them into Bcc yourself.
      </p>
    </section>
  );
}
