"use server";

import { revalidatePath } from "next/cache";
import { createClient } from "@/lib/supabase/server";

async function requireAdmin() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) throw new Error("Not signed in");

  const { data: profile } = await supabase
    .from("profiles")
    .select("is_admin, status")
    .eq("id", user.id)
    .single();

  if (!profile?.is_admin || profile.status !== "approved")
    throw new Error("Not authorized");

  return supabase;
}

export async function approveMember(profileId: string) {
  const supabase = await requireAdmin();
  const { error } = await supabase
    .from("profiles")
    .update({ status: "approved" })
    .eq("id", profileId);
  if (error) throw new Error("Could not update this member");
  revalidatePath("/admin");
}

export async function rejectMember(profileId: string) {
  const supabase = await requireAdmin();
  const { error } = await supabase
    .from("profiles")
    .update({ status: "rejected" })
    .eq("id", profileId);
  if (error) throw new Error("Could not update this member");
  revalidatePath("/admin");
}
