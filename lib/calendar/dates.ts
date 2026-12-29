// Dates are "YYYY-MM-DD" strings and times are "HH:MM" strings, both as read
// on a clock at the ranch, so nothing depends on the server's own time zone.
export const TIME_ZONE = "America/Los_Angeles";

export type CalendarEvent = {
  id: string;
  title: string;
  notes: string;
  allDay: boolean;
  // Exact start and end. Null for all-day events, which only have dates.
  startsAt: string | null;
  endsAt: string | null;
  firstDay: string;
  lastDay: string; // inclusive
  startTime: string;
  endTime: string;
  addedBy: string | null; // member id, for events added on this site
};

const localParts = new Intl.DateTimeFormat("en-CA", {
  timeZone: TIME_ZONE,
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

export function toLocal(date: Date): { day: string; time: string } {
  const p = Object.fromEntries(
    localParts.formatToParts(date).map((part) => [part.type, part.value])
  );
  return { day: `${p.year}-${p.month}-${p.day}`, time: `${p.hour}:${p.minute}` };
}

export function isDay(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return !isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

export function isTime(value: string): boolean {
  return /^([01]\d|2[0-3]):[0-5]\d$/.test(value);
}

export function addDays(day: string, count: number): string {
  const date = new Date(`${day}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + count);
  return date.toISOString().slice(0, 10);
}

export function addMonths(month: string, count: number): string {
  const date = new Date(`${month}-01T00:00:00Z`);
  date.setUTCMonth(date.getUTCMonth() + count);
  return date.toISOString().slice(0, 7);
}

// Every day shown on a month page: full weeks, Sunday to Saturday.
export function monthDays(month: string): string[] {
  const first = `${month}-01`;
  const last = addDays(`${addMonths(month, 1)}-01`, -1);
  const weekday = (day: string) => new Date(`${day}T00:00:00Z`).getUTCDay();
  const days: string[] = [];
  const end = addDays(last, 6 - weekday(last));
  for (let d = addDays(first, -weekday(first)); d <= end; d = addDays(d, 1)) days.push(d);
  return days;
}

export function formatDay(day: string, options: Intl.DateTimeFormatOptions): string {
  return new Intl.DateTimeFormat("en-US", { ...options, timeZone: "UTC" }).format(
    new Date(`${day}T00:00:00Z`)
  );
}

export function formatTime(time: string): string {
  const [hour, minute] = time.split(":").map(Number);
  const suffix = hour < 12 ? "am" : "pm";
  const shown = hour % 12 || 12;
  return minute ? `${shown}:${String(minute).padStart(2, "0")}${suffix}` : `${shown}${suffix}`;
}

export function describeWhen(event: CalendarEvent): string {
  const short = (day: string) =>
    formatDay(day, { weekday: "short", month: "short", day: "numeric" });
  const oneDay = event.firstDay === event.lastDay;
  if (event.allDay) {
    return oneDay ? short(event.firstDay) : `${short(event.firstDay)} to ${short(event.lastDay)}`;
  }
  const start = `${short(event.firstDay)}, ${formatTime(event.startTime)}`;
  return oneDay
    ? `${start} to ${formatTime(event.endTime)}`
    : `${start} to ${short(event.lastDay)}, ${formatTime(event.endTime)}`;
}
