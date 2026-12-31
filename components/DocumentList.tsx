import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { formatDay } from "@/lib/calendar/dates";
import { fileType, type RanchDocument } from "@/lib/documents";
import LogoutButton from "@/components/LogoutButton";

const day = (time: string) =>
  new Date(time).toLocaleDateString("en-US", {
    timeZone: "America/Los_Angeles",
    month: "short",
    day: "numeric",
    year: "numeric",
  });

const meetingDay = (day: string) =>
  formatDay(day, { month: "long", day: "numeric", year: "numeric" });

const PAGES = {
  documents: {
    heading: "Important Documents",
    newHref: "/documents/new",
    add: "Add a document",
    none: "No documents yet.",
    what: "documents",
  },
  minutes: {
    heading: "Meeting Minutes",
    newHref: "/minutes/new",
    add: "Add minutes",
    none: "No minutes yet.",
    what: "minutes",
  },
};

// The Important Documents page and the Meeting Minutes page.
export default async function DocumentList({ show }: { show: keyof typeof PAGES }) {
  const page = PAGES[show];
  const { supabase, isAdmin } = await requireMember();

  const query = supabase.from("documents").select("*");
  const { data, error } = await (show === "minutes"
    ? query.not("meeting_date", "is", null).order("meeting_date", { ascending: false })
    : query
  )
    .order("title")
    .returns<RanchDocument[]>();
  // Minutes are left out here, not in the query, so that the documents page also
  // works before the database has meeting dates.
  const documents = show === "minutes" ? data : data?.filter((d) => !d.meeting_date);

  // The database doesn't have the table (PGRST205) or the meeting dates (42703) yet.
  const notSetUp = error?.code === "PGRST205" || error?.code === "42703";

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">{page.heading}</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {isAdmin && !error && (
            <Link
              href={page.newHref}
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              {page.add}
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? `The ${page.what} page isn't set up yet.`
            : `The ${page.what} could not be loaded. Please try again later.`}
          {notSetUp && isAdmin && " It still needs its one-time database step in Supabase."}
        </p>
      ) : (
        <ul className="divide-y divide-gray-200 rounded-lg bg-white shadow">
          {!documents?.length && (
            <li className="px-3 py-2 text-sm text-gray-500">{page.none}</li>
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
                {document.meeting_date && (
                  <p>
                    Meeting: {meetingDay(document.meeting_date)}
                    {document.next_meeting_date && (
                      <span className="ml-4 inline-block">
                        Next meeting: {meetingDay(document.next_meeting_date)}
                      </span>
                    )}
                  </p>
                )}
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
