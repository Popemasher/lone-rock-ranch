import { postedLine, type Announcement } from "@/lib/announcements";

const SHOWN = 3;

// The announcements at the top of the dashboard. Takes no space when there are none.
export default function Announcements({ announcements }: { announcements: Announcement[] }) {
  if (!announcements.length) return null;
  const older = announcements.slice(SHOWN);

  return (
    <section
      aria-labelledby="announcements"
      className="mb-4 rounded-2xl border-l-4 border-ranch-gold bg-white px-5 py-3 shadow"
    >
      <h2 id="announcements" className="font-semibold text-ranch-brown">
        What’s new
      </h2>
      <List announcements={announcements.slice(0, SHOWN)} />
      {older.length > 0 && (
        <details className="group border-t border-gray-200 pt-1.5 text-sm">
          <summary className="cursor-pointer list-none text-gray-500 underline [&::-webkit-details-marker]:hidden">
            <span className="group-open:hidden">Show {older.length} more</span>
            <span className="hidden group-open:inline">Show fewer</span>
          </summary>
          <List announcements={older} />
        </details>
      )}
    </section>
  );
}

function List({ announcements }: { announcements: Announcement[] }) {
  return (
    <ul className="divide-y divide-gray-200">
      {announcements.map((a) => (
        <li key={a.id} className="py-1.5 text-sm">
          <span className="whitespace-pre-line break-words">{a.message}</span>
          <span className="ml-2 text-xs text-gray-500">{postedLine(a)}</span>
        </li>
      ))}
    </ul>
  );
}
