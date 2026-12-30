import { formatDay } from "@/lib/calendar/dates";

export type Visit = {
  id: string;
  first_day: string;
  last_day: string;
  visitors: string;
  story: string;
  created_by: string | null;
  author_name: string | null;
};

// These limits match the checks in supabase/log-book.sql.
export const EARLIEST_DAY = "1900-01-01";
export const MAX_VISITORS = 500;
export const MAX_STORY = 10000;

// "July 3 to 6, 2026", leaving out whatever the two days share.
export function visitDates({ first_day, last_day }: Visit): string {
  const full = (day: string) =>
    formatDay(day, { month: "long", day: "numeric", year: "numeric" });
  if (first_day === last_day) return full(first_day);
  if (first_day.slice(0, 4) !== last_day.slice(0, 4))
    return `${full(first_day)} to ${full(last_day)}`;

  const start = formatDay(first_day, { month: "long", day: "numeric" });
  const sameMonth = first_day.slice(0, 7) === last_day.slice(0, 7);
  return sameMonth
    ? `${start} to ${Number(last_day.slice(8))}, ${last_day.slice(0, 4)}`
    : `${start} to ${full(last_day)}`;
}
