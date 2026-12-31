import { NextResponse, type NextRequest } from "next/server";
import { requireAdmin } from "@/lib/auth";
import { connect } from "@/lib/xero";

// Xero sends the admin back here with a one-time code.
export async function GET(request: NextRequest) {
  await requireAdmin();
  const { searchParams, origin } = request.nextUrl;
  const finish = (result: string) => {
    const page = new URL("/admin/xero", origin);
    page.searchParams.set("result", result);
    const response = NextResponse.redirect(page);
    response.cookies.delete({ name: "xero_state", path: "/admin/xero" });
    return response;
  };

  const state = searchParams.get("state");
  if (!state || state !== request.cookies.get("xero_state")?.value) return finish("expired");
  const code = searchParams.get("code");
  if (!code) return finish("declined");

  try {
    await connect(code, `${origin}/admin/xero/callback`);
    return finish("connected");
  } catch (error) {
    console.error(error);
    return finish("failed");
  }
}
