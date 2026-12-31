import { NextResponse } from "next/server";
import { claimNightlyTurn, loadConnection, missingSettings, syncXero } from "@/lib/xero";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

// Vercel opens this every night (see vercel.json). Anyone could open it, so it
// tells nothing about the figures and works at most once every 12 hours.
export async function GET() {
  if (missingSettings().length) return NextResponse.json({ result: "not set up" });
  try {
    if (!(await loadConnection())) return NextResponse.json({ result: "not connected" });
    if (!(await claimNightlyTurn())) return NextResponse.json({ result: "already done" });
    await syncXero();
    return NextResponse.json({ result: "updated" });
  } catch (error) {
    console.error(error);
    return NextResponse.json({ result: "failed" }, { status: 500 });
  }
}
