// The groups on the Ranch Projects page, in the order they are shown. The keys match
// the check in supabase/projects.sql.
export const GROUPS = [
  { key: "ongoing", name: "Ongoing", hint: "Being worked on now" },
  { key: "proposed", name: "Proposed", hint: "Ideas to talk over" },
  {
    key: "maintenance",
    name: "General Maintenance Reminders",
    hint: "Upkeep that comes around again",
  },
  { key: "completed", name: "Completed", hint: "Finished projects" },
] as const;

export type Group = (typeof GROUPS)[number]["key"];

export type Project = {
  id: string;
  title: string;
  status: Group;
  timing: string;
  details: string;
  completed_on: string | null;
  created_by: string | null;
  author_name: string | null;
};

export function isGroup(value: string): value is Group {
  return GROUPS.some((group) => group.key === value);
}

// These limits match the checks in supabase/projects.sql.
export const MAX_TITLE = 150;
export const MAX_TIMING = 150;
export const MAX_DETAILS = 5000;
