import { redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import ContactForm from "@/components/ContactForm";

export default async function NewContactPage() {
  const { isAdmin } = await requireMember();
  if (!isAdmin) redirect("/directory");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add contact</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <ContactForm />
      </div>
    </div>
  );
}
