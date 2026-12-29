// The project's base address. Supabase also shows API addresses such as
// https://<project>.supabase.co/rest/v1/, and using one of those makes sign-in
// fail with "Invalid path specified in request URL", so drop any path.
export function supabaseUrl() {
  return new URL(process.env.NEXT_PUBLIC_SUPABASE_URL!.trim()).origin;
}
