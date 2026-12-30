"use client";

import { useState } from "react";
import Link from "next/link";
import type { Contact } from "@/lib/contacts";

const digits = (text: string) => text.replace(/\D/g, "");

// "(555) 010-0100 ext. 5" dials 5550100100.
const telHref = (phone: string) =>
  `tel:${phone.split(/\s*(?:ext|x)/i)[0].replace(/[^\d+]/g, "")}`;

function matches(contact: Contact, query: string) {
  const { id: _id, ...fields } = contact;
  const text = Object.values(fields).filter(Boolean).join(" ").toLowerCase();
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
  const trimmed = query.trim();
  const shown = trimmed ? contacts.filter((c) => matches(c, trimmed)) : contacts;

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

      {shown.length === 0 ? (
        <p className="rounded-2xl bg-white p-6 text-sm text-gray-500 shadow">
          No one matches &ldquo;{trimmed}&rdquo;.
        </p>
      ) : (
        <ul className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {shown.map((c) => (
            <li key={c.id} className="min-w-0 rounded-2xl bg-white p-5 shadow">
              <div className="flex items-start justify-between gap-3">
                <h2 className="min-w-0 break-words font-semibold">{c.full_name}</h2>
                {isAdmin && (
                  <Link
                    href={`/directory/${c.id}/edit`}
                    aria-label={`Edit ${c.full_name}`}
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
    </>
  );
}
