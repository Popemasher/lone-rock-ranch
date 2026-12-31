import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { fileType, type RanchDocument } from "@/lib/documents";
import LogoutButton from "@/components/LogoutButton";

const day = (time: string) =>
  new Date(time).toLocaleDateString("en-US", {
    timeZone: "America/Los_Angeles",
    month: "short",
    day: "numeric",
    year: "numeric",
  });

export default async function DocumentsPage() {
  const { supabase, isAdmin } = await requireMember();

  const { data: documents, error } = await supabase
    .from("documents")
    .select("*")
    .order("title")
    .returns<RanchDocument[]>();

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Important Documents</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {isAdmin && !error && (
            <Link
              href="/documents/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              Add a document
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "The documents page isn't set up yet."
            : "The documents could not be loaded. Please try again later."}
          {notSetUp && isAdmin && " It still needs its one-time database step in Supabase."}
        </p>
      ) : (
        <ul className="divide-y divide-gray-200 rounded-lg bg-white shadow">
          {!documents?.length && (
            <li className="px-3 py-2 text-sm text-gray-500">No documents yet.</li>
          )}
          {documents?.map((document) => (
            <li key={document.id} className="flex items-baseline gap-4 px-3 py-2 text-sm">
              <div className="min-w-0 flex-1">
                <a
                  href={`/documents/${document.id}/open`}
                  target="_blank"
                  rel="noreferrer"
                  className="break-words font-semibold text-ranch-green underline"
                >
                  {document.title}
                </a>
                <span className="ml-2 text-xs text-gray-500">
                  {fileType(document.file_ext)?.name}, added {day(document.file_added_at)}
                </span>
                {document.note && <p className="break-words text-gray-600">{document.note}</p>}
              </div>
              {isAdmin && (
                <Link
                  href={`/documents/${document.id}/edit`}
                  aria-label={`Edit or replace ${document.title}`}
                  className="shrink-0 text-xs text-gray-500 underline"
                >
                  Edit or replace
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
