"use server";

import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

// Uses up the one-time code from an email link and signs the member in.
export async function confirmLink(formData: FormData) {
  const tokenHash = String(formData.get("token_hash") ?? "");
  const isReset = formData.get("type") === "recovery";

  const supabase = await createClient();
  const { error } = await supabase.auth.verifyOtp({
    token_hash: tokenHash,
    type: isReset ? "recovery" : "email",
  });

  if (isReset) {
    redirect(error ? "/forgot-password?expired=1" : "/reset-password");
  }

  if (error) {
    const message =
      "That link has expired or was already used. Try signing in. If that doesn't work, request access again to get a new email.";
    redirect(`/login?message=${encodeURIComponent(message)}`);
  }

  redirect("/");
}
