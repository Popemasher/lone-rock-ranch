import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

// For pages that only approved members may open.
export async function requireMember() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) redirect("/login");

  const { data: profile } = await supabase
    .from("profiles")
    .select("status, is_admin")
    .eq("id", user.id)
    .single();

  if (!profile || profile.status !== "approved") redirect("/pending");

  return { supabase, userId: user.id, isAdmin: profile.is_admin as boolean };
}

type Member = Awaited<ReturnType<typeof requireMember>>;

// Only admins and the primary members may see anything about finances. A primary
// member is an account that an admin has connected to a finance page. The database
// enforces the same rule, in private.can_view_finances().
export async function canViewFinances({
  supabase,
  userId,
  isAdmin,
}: Pick<Member, "supabase" | "userId" | "isAdmin">): Promise<boolean> {
  if (isAdmin) return true;
  const { data } = await supabase
    .from("finance_members")
    .select("id")
    .eq("profile_id", userId)
    .maybeSingle();
  return Boolean(data);
}

// For pages that only admins may open.
export async function requireAdmin() {
  const member = await requireMember();
  if (!member.isAdmin) redirect("/dashboard");
  return member;
}
