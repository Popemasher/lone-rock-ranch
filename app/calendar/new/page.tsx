import EventForm from "@/components/EventForm";
import { requireMember } from "@/lib/auth";
import { isDay } from "@/lib/calendar/dates";

export default async function NewEventPage({
  searchParams,
}: {
  searchParams: Promise<{ day?: string | string[] }>;
}) {
  await requireMember();
  const { day } = await searchParams;

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add an event</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <EventForm day={typeof day === "string" && isDay(day) ? day : ""} />
      </div>
    </div>
  );
}
