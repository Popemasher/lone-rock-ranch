import { headers } from "next/headers";
import Link from "next/link";
import { redirect } from "next/navigation";
import LogoutButton from "@/components/LogoutButton";
import SubscribeBox from "@/components/SubscribeBox";
import { deleteEvent } from "@/app/calendar/actions";
import { requireMember } from "@/lib/auth";
import {
  addMonths,
  describeWhen,
  formatDay,
  formatTime,
  isDay,
  monthDays,
  toLocal,
  type CalendarEvent,
} from "@/lib/calendar/dates";
import { explainFailure, feedToken, listEvents, settingsProblem } from "@/lib/calendar/google";

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export default async function CalendarPage({
  searchParams,
}: {
  searchParams: Promise<{ month?: string | string[] }>;
}) {
  const { supabase, isAdmin } = await requireMember();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const today = toLocal(new Date()).day;
  const { month: asked } = await searchParams;
  const month =
    typeof asked === "string" && isDay(`${asked}-01`) ? asked : today.slice(0, 7);
  const days = monthDays(month);

  let problem = settingsProblem();
  const ready = problem === null;
  let events: CalendarEvent[] | null = null;
  if (ready) {
    try {
      events = await listEvents(days[0], days[days.length - 1]);
    } catch (error) {
      console.error(error);
      problem = explainFailure(error);
    }
  }
  const inMonth = events?.filter(
    (e) => e.firstDay.slice(0, 7) <= month && e.lastDay.slice(0, 7) >= month
  );
  const host = (await headers()).get("host") ?? "lonerockranch.org";
  const navClass = "rounded-lg border border-ranch-green px-3 py-1 text-sm text-ranch-green";

  return (
    <div className="mx-auto max-w-5xl px-4 py-10">
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Ranch Calendar</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {ready && (
            <Link
              href="/calendar/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              Add event
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {!events || !inMonth ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {ready
            ? "The calendar could not be loaded. Please try again later."
            : "The calendar is not connected yet."}
          {isAdmin && problem && (
            <span className="mt-2 block text-ranch-brown">For admins: {problem}</span>
          )}
        </p>
      ) : (
        <>
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-lg font-semibold">
              {formatDay(`${month}-01`, { month: "long", year: "numeric" })}
            </h2>
            <nav className="flex gap-2" aria-label="Change month">
              <Link href={`/calendar?month=${addMonths(month, -1)}`} className={navClass}>
                Previous
              </Link>
              <Link href="/calendar" className={navClass}>
                Today
              </Link>
              <Link href={`/calendar?month=${addMonths(month, 1)}`} className={navClass}>
                Next
              </Link>
            </nav>
          </div>

          {/* Phones get only the list below; a month grid is too narrow there. */}
          <div className="hidden overflow-hidden rounded-2xl bg-white shadow sm:block">
            <div className="grid grid-cols-7 border-b text-center text-xs font-semibold text-gray-500">
              {WEEKDAYS.map((name) => (
                <div key={name} className="py-2">
                  {name}
                </div>
              ))}
            </div>
            <div className="grid grid-cols-7">
              {days.map((day) => (
                <div
                  key={day}
                  className={`min-h-24 min-w-0 border-b border-r p-1 ${
                    day.startsWith(month) ? "" : "bg-gray-50 text-gray-400"
                  }`}
                >
                  <Link
                    href={`/calendar/new?day=${day}`}
                    aria-label={`Add an event on ${formatDay(day, { month: "long", day: "numeric" })}`}
                    className={`inline-block rounded-full px-2 text-xs ${
                      day === today ? "bg-ranch-gold font-bold text-white" : ""
                    }`}
                  >
                    {Number(day.slice(8))}
                  </Link>
                  {events
                    .filter((e) => e.firstDay <= day && e.lastDay >= day)
                    .map((e) => (
                      <a
                        key={e.id}
                        href={`#event-${e.id}`}
                        title={`${e.title} (${describeWhen(e)})`}
                        className="mt-1 block truncate rounded bg-ranch-green px-1 text-xs text-white"
                      >
                        {!e.allDay && e.firstDay === day && `${formatTime(e.startTime)} `}
                        {e.title}
                      </a>
                    ))}
                </div>
              ))}
            </div>
          </div>

          <ul className="mt-6 flex flex-col gap-3">
            {inMonth.length === 0 && (
              <li className="rounded-2xl bg-white p-5 text-sm text-gray-500 shadow">
                Nothing is planned this month.
              </li>
            )}
            {inMonth.map((e) => (
              <li
                key={e.id}
                id={`event-${e.id}`}
                className="flex items-start justify-between gap-4 rounded-2xl bg-white p-4 shadow target:ring-2 target:ring-ranch-gold"
              >
                <div className="min-w-0">
                  <p className="break-words font-semibold">{e.title}</p>
                  <p className="text-sm text-gray-500">{describeWhen(e)}</p>
                  {e.notes && (
                    <p className="mt-1 whitespace-pre-line break-words text-sm">{e.notes}</p>
                  )}
                </div>
                {e.addedBy && (isAdmin || e.addedBy === user.id) && (
                  <details className="shrink-0 text-right text-sm">
                    <summary className="cursor-pointer text-gray-500 underline">Remove</summary>
                    <form action={deleteEvent.bind(null, e.id, month)}>
                      <button className="mt-2 rounded-lg bg-red-600 px-3 py-1 font-semibold text-white">
                        Yes, remove it
                      </button>
                    </form>
                  </details>
                )}
              </li>
            ))}
          </ul>

          <SubscribeBox host={host} path={`/calendar/feed/${feedToken(user.id)}.ics`} />
        </>
      )}
    </div>
  );
}
