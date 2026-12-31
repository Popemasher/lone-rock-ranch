import Link from "next/link";
import { requireAdmin } from "@/lib/auth";
import { postedLine, shortDay, today, type Announcement } from "@/lib/announcements";
import LogoutButton from "@/components/LogoutButton";

// Where admins write and change announcements. Members read them on the dashboard.
export default async function AnnouncementsPage() {
  const { supabase } = await requireAdmin();

  const { data: announcements, error } = await supabase
    .from("announcements")
    .select("*")
    .order("created_at", { ascending: false })
    .returns<Announcement[]>();

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";
  const now = today();

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Announcements</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {!error && (
            <Link
              href="/announcements/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              Add an announcement
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "Announcements aren't set up yet. They still need their one-time database step in Supabase."
            : "The announcements could not be loaded. Please try again later."}
        </p>
      ) : (
        <ul className="divide-y divide-gray-200 rounded-lg bg-white shadow">
          {!announcements?.length && (
            <li className="px-3 py-1.5 text-sm text-gray-500">Nothing here yet.</li>
          )}
          {announcements?.map((a) => {
            const ended = a.show_until !== null && a.show_until < now;
            return (
              <li key={a.id} className="flex items-baseline gap-4 px-3 py-1.5 text-sm">
                <div className="min-w-0 flex-1">
                  <p
                    className={`whitespace-pre-line break-words ${ended ? "text-gray-500" : ""}`}
                  >
                    {a.message}
                  </p>
                  <p className="text-xs text-gray-500">
                    {postedLine(a)}.{" "}
                    {!a.show_until
                      ? "Shown until deleted"
                      : ended
                        ? `No longer shown (ended ${shortDay(a.show_until)})`
                        : `Shown through ${shortDay(a.show_until)}`}
                  </p>
                </div>
                <Link
                  href={`/announcements/${a.id}/edit`}
                  aria-label={`Edit ${a.message.slice(0, 60)}`}
                  className="text-xs text-gray-500 underline"
                >
                  Edit
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
