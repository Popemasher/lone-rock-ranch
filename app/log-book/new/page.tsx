import { requireMember } from "@/lib/auth";
import VisitForm from "@/components/VisitForm";

export default async function NewVisitPage() {
  await requireMember();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Sign the log book</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <VisitForm />
      </div>
    </div>
  );
}
