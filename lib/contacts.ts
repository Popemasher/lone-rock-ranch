export type Contact = {
  id: string;
  full_name: string;
  family_group: string | null;
  phone: string | null;
  other_phone: string | null;
  email: string | null;
  address: string | null;
  notes: string | null;
};

export const CONTACT_COLUMNS =
  "id, full_name, family_group, phone, other_phone, email, address, notes";

// The form's fields. The limits match the checks in supabase/directory.sql.
export const CONTACT_FIELDS = [
  { name: "full_name", label: "Name", type: "text", max: 200 },
  { name: "family_group", label: "Family or household", type: "text", max: 200 },
  { name: "phone", label: "Phone", type: "tel", max: 200 },
  { name: "other_phone", label: "Other phone", type: "tel", max: 200 },
  { name: "email", label: "Email", type: "email", max: 200 },
  { name: "address", label: "Address", type: "textarea", max: 500 },
  { name: "notes", label: "Notes (all members can see these)", type: "textarea", max: 1000 },
] as const;
