import { NextResponse, type NextRequest } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { isId, MAX_ORIGINAL_BYTES, type Album, type Photo } from "@/lib/photos/photos";
import {
  albumFolder,
  driveConnected,
  openTicket,
  sealTicket,
  sendChunk,
  startUpload,
} from "@/lib/photos/drive";

const refuse = (status: number) => NextResponse.json({ error: true }, { status });

async function currentUser() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  return { supabase, user };
}

function failed(error: unknown) {
  console.error(error);
  return refuse(502);
}

// Opens an upload for one photo that the member has just added.
export async function POST(request: NextRequest) {
  const { supabase, user } = await currentUser();
  if (!user) return refuse(401);
  if (!driveConnected()) return refuse(409);

  const body = await request.json().catch(() => null);
  const { photoId, name, type, size } = body ?? {};
  if (!isId(photoId) || typeof name !== "string" || typeof type !== "string") return refuse(400);
  if (!Number.isInteger(size) || size < 1 || size > MAX_ORIGINAL_BYTES) return refuse(400);
  // Some computers don't know the type of an iPhone photo and leave it empty.
  if (type && !/^image\/[\w.+-]+$/.test(type)) return refuse(400);

  // The database shows photos to approved members only.
  const { data: photo } = await supabase
    .from("photos")
    .select("*")
    .eq("id", photoId)
    .maybeSingle<Photo>();
  if (!photo || photo.original_saved) return refuse(404);
  if (photo.created_by !== user.id) return refuse(403);
  const { data: album } = await supabase
    .from("albums")
    .select("*")
    .eq("id", photo.album_id)
    .maybeSingle<Album>();
  if (!album) return refuse(404);

  try {
    const session = await startUpload({
      name: [photo.taken_on, name.slice(-150)].filter(Boolean).join(" "),
      type: type || "application/octet-stream",
      size,
      folder: await albumFolder(album),
      photoId,
    });
    return NextResponse.json({
      ticket: sealTicket({ session, photoId, userId: user.id, size }),
    });
  } catch (error) {
    return failed(error);
  }
}

// Passes one piece of the file on to Google Drive.
export async function PUT(request: NextRequest) {
  const { supabase, user } = await currentUser();
  if (!user) return refuse(401);
  const ticket = openTicket(request.headers.get("x-upload-ticket") ?? "");
  if (!ticket || ticket.userId !== user.id) return refuse(403);

  const start = Number(request.headers.get("x-upload-start"));
  const chunk = Buffer.from(await request.arrayBuffer());
  if (!Number.isInteger(start) || start < 0 || start + chunk.length > ticket.size)
    return refuse(400);

  try {
    const result = await sendChunk(ticket.session, chunk, start, ticket.size);
    if (!result.done) return NextResponse.json(result);
  } catch (error) {
    return failed(error);
  }
  const { error } = await supabase
    .from("photos")
    .update({ original_saved: true })
    .eq("id", ticket.photoId);
  if (error) return failed(error);
  return NextResponse.json({ done: true });
}
