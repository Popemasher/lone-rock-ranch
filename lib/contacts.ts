export type Contact = {
  id: string;
  full_name: string;
  // Missing until the nickname column in supabase/directory.sql is added.
  nickname?: string | null;
  family_group: string | null;
  phone: string | null;
  other_phone: string | null;
  email: string | null;
  address: string | null;
  notes: string | null;
};

// The name to show: a nickname takes the place of the first name, so
// "Rebecca Example" with the nickname "Becky" is "Becky Example".
export function displayName({ full_name, nickname }: Pick<Contact, "full_name" | "nickname">) {
  const [first, ...rest] = full_name.trim().split(/\s+/);
  return [nickname?.trim() || first, ...rest].join(" ");
}

// The form's fields. The limits match the checks in supabase/directory.sql.
export const CONTACT_FIELDS = [
  { name: "full_name", label: "Name", type: "text", max: 200 },
  { name: "nickname", label: "Nickname (shown instead of the first name)", type: "text", max: 100 },
  { name: "family_group", label: "Family or household", type: "text", max: 200 },
  { name: "phone", label: "Phone", type: "tel", max: 200 },
  { name: "other_phone", label: "Other phone", type: "tel", max: 200 },
  { name: "email", label: "Email", type: "email", max: 200 },
  { name: "address", label: "Address", type: "textarea", max: 500 },
  { name: "notes", label: "Notes (all members can see these)", type: "textarea", max: 1000 },
] as const;
