import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { displayName, type Contact } from "@/lib/contacts";
import ContactList from "@/components/ContactList";
import LogoutButton from "@/components/LogoutButton";

export default async function DirectoryPage() {
  const { supabase, isAdmin } = await requireMember();

  const { data: contacts, error } = await supabase
    .from("contacts")
    .select("*")
    .order("full_name", { ascending: true })
    .returns<Contact[]>();

  // Keep families together by sorting on the last word of the name.
  const lastName = (c: Contact) => c.full_name.trim().split(/\s+/).pop()!;
  contacts?.sort(
    (a, b) =>
      lastName(a).localeCompare(lastName(b)) ||
      displayName(a).localeCompare(displayName(b))
  );

  return (
    <div className="mx-auto max-w-4xl px-4 py-10">
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Family Directory</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {isAdmin && (
            <Link
              href="/directory/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              Add contact
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          The directory could not be loaded. Please try again later.
          {isAdmin &&
            " If it has never worked, run supabase/directory.sql in the Supabase SQL Editor."}
        </p>
      ) : !contacts?.length ? (
        <p className="rounded-2xl bg-white p-6 text-sm text-gray-500 shadow">
          No contacts have been added yet.
        </p>
      ) : (
        <ContactList contacts={contacts} isAdmin={isAdmin} />
      )}
    </div>
  );
}
