import { randomBytes } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { requireAdmin } from "@/lib/auth";
import { authorizeUrl, missingSettings } from "@/lib/xero";

// Sends the admin to Xero to give the site permission to read.
export async function GET(request: NextRequest) {
  await requireAdmin();
  const { origin, protocol } = request.nextUrl;
  if (missingSettings().length) return NextResponse.redirect(new URL("/admin/xero", origin));

  const state = randomBytes(24).toString("base64url");
  const response = NextResponse.redirect(authorizeUrl(`${origin}/admin/xero/callback`, state));
  response.cookies.set("xero_state", state, {
    httpOnly: true,
    secure: protocol === "https:",
    sameSite: "lax",
    path: "/admin/xero",
    maxAge: 600,
  });
  return response;
}
