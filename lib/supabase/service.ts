import "server-only";
import { createClient } from "@supabase/supabase-js";
import { supabaseUrl } from "./url";

// Signs in to the database as the site itself, which skips every member rule.
// Only for the Xero connection: the nightly update runs with nobody signed in,
// and no member may read the connection. Check requireAdmin() first wherever a
// person asks for it. Null until SUPABASE_SECRET_KEY is set.
export function createServiceClient() {
  const key = process.env.SUPABASE_SECRET_KEY?.trim();
  if (!key) return null;
  return createClient(supabaseUrl(), key, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}
