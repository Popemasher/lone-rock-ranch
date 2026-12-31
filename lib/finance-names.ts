import type { requireMember } from "@/lib/auth";
import { displayName, type Contact } from "@/lib/contacts";
import type { FinanceMember, NamedMember } from "@/lib/finances";

type Supabase = Awaited<ReturnType<typeof requireMember>>["supabase"];

const same = (value: string | null) => value?.trim().toLowerCase() || null;

// Adds the name to show, using nicknames from the family directory. A member is
// found there by full name, or by email if only one person has that email.
export async function addNames(
  supabase: Supabase,
  members: FinanceMember[]
): Promise<NamedMember[]> {
  // If the directory can't be loaded, this simply shows full names.
  const { data } = await supabase.from("contacts").select("*").returns<Contact[]>();
  const contacts = data ?? [];

  return members.map((member) => {
    const byEmail = contacts.filter((c) => same(c.email) && same(c.email) === same(member.email));
    const contact =
      contacts.find((c) => same(c.full_name) === same(member.full_name)) ??
      (byEmail.length === 1 ? byEmail[0] : undefined);
    return {
      ...member,
      name: displayName({ full_name: member.full_name, nickname: contact?.nickname }),
    };
  });
}
