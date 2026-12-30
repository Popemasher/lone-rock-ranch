"use client";

import { useState } from "react";
import Link from "next/link";
import EmailBar from "@/components/EmailBar";
import { CONTACT_FIELDS, displayName, type Contact } from "@/lib/contacts";
import { emailOf } from "@/lib/email-links";

const digits = (text: string) => text.replace(/\D/g, "");

// "(555) 010-0100 ext. 5" dials 5550100100.
const telHref = (phone: string) =>
  `tel:${phone.split(/\s*(?:ext|x)/i)[0].replace(/[^\d+]/g, "")}`;

function matches(contact: Contact, query: string) {
  const text = CONTACT_FIELDS.map((f) => contact[f.name] ?? "")
    .join(" ")
    .toLowerCase();
  if (query.toLowerCase().split(/\s+/).every((word) => text.includes(word)))
    return true;

  // Lets "5550100" find "(555) 010-0", however the number was typed.
  const isNumber = /^[\d\s()+.-]+$/.test(query) && digits(query).length >= 3;
  return (
    isNumber &&
    [contact.phone, contact.other_phone].some(
      (phone) => phone && digits(phone).includes(digits(query))
    )
  );
}

export default function ContactList({
  contacts,
  isAdmin,
}: {
  contacts: Contact[];
  isAdmin: boolean;
}) {
  const [query, setQuery] = useState("");
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  const trimmed = query.trim();
  const shown = trimmed ? contacts.filter((c) => matches(c, trimmed)) : contacts;

  // Ticks stay on while the search changes, so people can be gathered in turns.
  const selected = contacts.filter((c) => ticked.has(c.id) && emailOf(c));
  const reachable = shown.filter(emailOf);
  const allTicked = reachable.length > 0 && reachable.every((c) => ticked.has(c.id));

  function tick(people: Contact[], on: boolean) {
    const next = new Set(ticked);
    for (const { id } of people) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setTicked(next);
  }

  return (
    <>
      <input
        type="search"
        aria-label="Search the directory"
        placeholder="Search by name, family, phone or email"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        className="mb-4 w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-base outline-none focus:border-ranch-green"
      />

      {reachable.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-sm">
          <p className="text-gray-500">
            To send an email, tick the people you want.
            {reachable.length < shown.length &&
              ` No email address for ${shown.length - reachable.length} of these ${shown.length}.`}
          </p>
          <button
            type="button"
            onClick={() => tick(reachable, !allTicked)}
            className="rounded-lg border border-ranch-green bg-white px-3 py-2 font-semibold text-ranch-green"
          >
            {allTicked ? "Untick" : "Tick"} {trimmed ? `these ${reachable.length}` : "everyone"}
          </button>
        </div>
      )}

      {shown.length === 0 ? (
        <p className="rounded-2xl bg-white p-6 text-sm text-gray-500 shadow">
          No one matches &ldquo;{trimmed}&rdquo;.
        </p>
      ) : (
        <ul className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {shown.map((c) => (
            <li key={c.id} className="min-w-0 rounded-2xl bg-white p-5 shadow">
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  {emailOf(c) && (
                    <input
                      type="checkbox"
                      aria-label={`Email ${displayName(c)}`}
                      checked={ticked.has(c.id)}
                      onChange={(e) => tick([c], e.target.checked)}
                      className="mt-0.5 h-5 w-5 shrink-0 accent-ranch-green"
                    />
                  )}
                  <h2 className="min-w-0 break-words font-semibold">{displayName(c)}</h2>
                </div>
                {isAdmin && (
                  <Link
                    href={`/directory/${c.id}/edit`}
                    aria-label={`Edit ${displayName(c)}`}
                    className="text-sm text-gray-500 underline"
                  >
                    Edit
                  </Link>
                )}
              </div>
              {c.family_group && (
                <p className="break-words text-sm text-gray-500">{c.family_group}</p>
              )}
              <div className="mt-3 flex flex-col gap-1 break-words text-sm">
                {[c.phone, c.other_phone].map(
                  (phone, i) =>
                    phone && (
                      <a key={i} href={telHref(phone)} className="text-ranch-green underline">
                        {phone}
                      </a>
                    )
                )}
                {c.email && (
                  <a href={`mailto:${c.email}`} className="text-ranch-green underline">
                    {c.email}
                  </a>
                )}
                {c.address && <p className="whitespace-pre-line">{c.address}</p>}
                {c.notes && (
                  <p className="whitespace-pre-line text-gray-500">{c.notes}</p>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      {selected.length > 0 && (
        <EmailBar selected={selected} onClear={() => setTicked(new Set())} />
      )}
    </>
  );
}
