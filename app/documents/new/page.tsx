import { requireAdmin } from "@/lib/auth";
import DocumentForm from "@/components/DocumentForm";

export default async function NewDocumentPage() {
  await requireAdmin();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add a document</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <DocumentForm />
      </div>
    </div>
  );
}
