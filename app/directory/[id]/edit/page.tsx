import { notFound, redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { CONTACT_COLUMNS, type Contact } from "@/lib/contacts";
import ContactForm from "@/components/ContactForm";
import { deleteContact } from "../../actions";

export default async function EditContactPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase, isAdmin } = await requireMember();
  if (!isAdmin) redirect("/directory");

  const { data: contact } = await supabase
    .from("contacts")
    .select(CONTACT_COLUMNS)
    .eq("id", id)
    .maybeSingle<Contact>();
  if (!contact) notFound();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit contact</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <ContactForm contact={contact} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this contact</summary>
        <form action={deleteContact.bind(null, contact.id)} className="mt-3">
          <p className="mb-3 break-words">
            This permanently removes {contact.full_name} from the directory.
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
