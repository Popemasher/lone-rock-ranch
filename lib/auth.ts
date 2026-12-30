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

// For pages that only admins may open.
export async function requireAdmin() {
  const member = await requireMember();
  if (!member.isAdmin) redirect("/dashboard");
  return member;
}
