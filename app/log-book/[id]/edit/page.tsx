import { notFound, redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { visitDates, type Visit } from "@/lib/visits";
import VisitForm from "@/components/VisitForm";
import { deleteVisit } from "../../actions";

export default async function EditVisitPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase, userId, isAdmin } = await requireMember();

  const { data: visit } = await supabase
    .from("visits")
    .select("*")
    .eq("id", id)
    .maybeSingle<Visit>();
  if (!visit) notFound();
  if (!isAdmin && visit.created_by !== userId) redirect("/log-book");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit entry</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <VisitForm visit={visit} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this entry</summary>
        <form action={deleteVisit.bind(null, visit.id)} className="mt-3">
          <p className="mb-3">
            This permanently removes the {visitDates(visit)} visit from the log
            book. Any photos stay in the Photos section.
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
