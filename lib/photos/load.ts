import "server-only";
import { notFound } from "next/navigation";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isId, type Album } from "./photos";

export async function loadAlbum(supabase: SupabaseClient, id: string): Promise<Album> {
  if (!isId(id)) notFound();
  const { data: album } = await supabase
    .from("albums")
    .select("*")
    .eq("id", id)
    .maybeSingle<Album>();
  if (!album) notFound();
  return album;
}
