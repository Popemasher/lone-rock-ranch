import type { Contact } from "@/lib/contacts";

// The address in a contact's email field, or null when there isn't a usable one.
export const emailOf = (contact: Contact) =>
  contact.email?.match(/[^\s<>,;:"?&]+@[^\s<>,;:"?&]+/)?.[0] ?? null;

// Each address once, because a couple may share one.
export function addressesOf(contacts: Contact[]) {
  const unique = new Map<string, string>();
  for (const contact of contacts) {
    const email = emailOf(contact);
    if (email && !unique.has(email.toLowerCase())) unique.set(email.toLowerCase(), email);
  }
  return [...unique.values()];
}

// Both links use Bcc, so the people who get the email don't see each other's
// addresses and a "Reply all" reaches only the sender.
const list = (addresses: string[]) => addresses.map(encodeURIComponent).join(",");

export const mailtoHref = (addresses: string[]) => `mailto:?bcc=${list(addresses)}`;

export const gmailHref = (addresses: string[]) =>
  `https://mail.google.com/mail/?view=cm&fs=1&bcc=${list(addresses)}`;
