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
    .select("is_admin")
    .eq("id", user.id)
    .single();

  if (!profile?.is_admin) throw new Error("Not authorized");

  return supabase;
}

export async function approveMember(profileId: string) {
  const supabase = await requireAdmin();
  await supabase
    .from("profiles")
    .update({ status: "approved" })
    .eq("id", profileId);
  revalidatePath("/admin");
}

export async function rejectMember(profileId: string) {
  const supabase = await requireAdmin();
  await supabase
    .from("profiles")
    .update({ status: "rejected" })
    .eq("id", profileId);
  revalidatePath("/admin");
}
