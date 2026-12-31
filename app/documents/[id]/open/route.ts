import { NextResponse } from "next/server";
import { requireMember } from "@/lib/auth";
import { BUCKET, filePath, fileType, isId, type RanchDocument } from "@/lib/documents";

// Opens a document through a link that works for one minute. The database only
// makes these for approved members.
export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { supabase } = await requireMember();

  const { data: document } = isId(id)
    ? await supabase.from("documents").select("*").eq("id", id).maybeSingle<RanchDocument>()
    : { data: null };
  if (!document) return new NextResponse("This document is no longer here.", { status: 404 });

  const { data, error } = await supabase.storage
    .from(BUCKET)
    .createSignedUrl(filePath(document), 60, {
      download: fileType(document.file_ext)?.opens ? undefined : document.file_name,
    });
  if (error || !data) {
    console.error(error);
    return new NextResponse("This document could not be opened. Please try again later.", {
      status: 502,
    });
  }
  return NextResponse.redirect(data.signedUrl, { headers: { "Cache-Control": "no-store" } });
}
