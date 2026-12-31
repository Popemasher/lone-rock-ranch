import { notFound } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import { isId, type RanchDocument } from "@/lib/documents";
import DocumentForm from "@/components/DocumentForm";
import { deleteDocument } from "../../actions";

export default async function EditDocumentPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase } = await requireAdmin();
  if (!isId(id)) notFound();

  const { data: document } = await supabase
    .from("documents")
    .select("*")
    .eq("id", id)
    .maybeSingle<RanchDocument>();
  if (!document) notFound();
  const minutes = Boolean(document.meeting_date);

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">
        Edit or replace {minutes ? "minutes" : "document"}
      </h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <DocumentForm document={document} minutes={minutes} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">
          Delete {minutes ? "these minutes" : "this document"}
        </summary>
        <form action={deleteDocument.bind(null, document.id)} className="mt-3">
          <p className="mb-3 break-words">
            This permanently removes “{document.title}” and its file from the site.
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
