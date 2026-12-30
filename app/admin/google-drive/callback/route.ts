import { NextResponse, type NextRequest } from "next/server";
import { requireAdmin } from "@/lib/auth";
import { exchangeCode } from "@/lib/photos/drive";

// Google sends the admin back here with a one-time code.
export async function GET(request: NextRequest) {
  await requireAdmin();
  const { searchParams, origin } = request.nextUrl;
  const page = new URL("/admin/google-drive", origin);
  const finish = (result: string, code?: string) => {
    page.searchParams.set("result", result);
    const response = NextResponse.redirect(page);
    response.cookies.delete({ name: "drive_state", path: "/admin/google-drive" });
    if (code) {
      // Shown once on the next page for the admin to copy, and never in an address.
      response.cookies.set("drive_token", code, {
        httpOnly: true,
        secure: page.protocol === "https:",
        sameSite: "lax",
        path: "/admin/google-drive",
        maxAge: 600,
      });
    }
    return response;
  };

  const state = searchParams.get("state");
  if (!state || state !== request.cookies.get("drive_state")?.value) return finish("expired");
  const code = searchParams.get("code");
  if (!code) return finish("declined");

  try {
    const token = await exchangeCode(code, `${origin}/admin/google-drive/callback`);
    return token ? finish("connected", token) : finish("declined");
  } catch (error) {
    console.error(error);
    return finish("failed");
  }
}
