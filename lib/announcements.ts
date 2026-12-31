import { formatDay, toLocal } from "@/lib/calendar/dates";

export type Announcement = {
  id: string;
  message: string;
  show_until: string | null;
  author_name: string | null;
  created_at: string;
};

// This limit matches the check in supabase/announcements.sql.
export const MAX_MESSAGE = 500;

// How long a new announcement is shown unless the writer picks another day.
export const DEFAULT_DAYS = 14;

export const today = () => toLocal(new Date()).day;

export const shortDay = (day: string) =>
  formatDay(day, { month: "short", day: "numeric", year: "numeric" });

export const postedLine = (a: Announcement) =>
  `${shortDay(toLocal(new Date(a.created_at)).day)}${a.author_name ? `, ${a.author_name}` : ""}`;
