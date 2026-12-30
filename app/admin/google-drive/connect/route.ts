import { randomBytes } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { requireAdmin } from "@/lib/auth";
import { DRIVE_SCOPE, driveClient } from "@/lib/photos/drive";

// Sends the admin to Google to give the site permission.
export async function GET(request: NextRequest) {
  await requireAdmin();
  const client = driveClient();
  const page = new URL("/admin/google-drive", request.nextUrl.origin);
  if (!client) return NextResponse.redirect(page);

  const state = randomBytes(24).toString("base64url");
  const google = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  google.search = new URLSearchParams({
    client_id: client.id,
    redirect_uri: `${request.nextUrl.origin}/admin/google-drive/callback`,
    response_type: "code",
    scope: DRIVE_SCOPE,
    access_type: "offline", // keeps working after the admin leaves
    prompt: "consent select_account",
    state,
  }).toString();

  const response = NextResponse.redirect(google);
  response.cookies.set("drive_state", state, {
    httpOnly: true,
    secure: page.protocol === "https:",
    sameSite: "lax",
    path: "/admin/google-drive",
    maxAge: 600,
  });
  return response;
}
