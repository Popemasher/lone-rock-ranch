import { createClient } from "@/lib/supabase/server";
import { addDays, toLocal } from "@/lib/calendar/dates";
import { calendarSettings, listEvents, memberFromFeedToken } from "@/lib/calendar/google";
import { toIcs } from "@/lib/calendar/ics";

const notFound = () => new Response("Not found", { status: 404 });

// The subscription link that members paste into their own calendar app.
export async function GET(
  _request: Request,
  { params }: { params: Promise<{ token: string }> }
) {
  if (!calendarSettings()) return notFound();
  const { token } = await params;
  const memberId = memberFromFeedToken(token.replace(/\.ics$/, ""));
  if (!memberId) return notFound();

  // The link stops working if the member is no longer approved.
  const supabase = await createClient();
  const { data: approved, error } = await supabase.rpc("is_approved_member", {
    member: memberId,
  });
  if (error) {
    console.error("is_approved_member failed. Has supabase/calendar.sql been run?");
    return new Response("Temporarily unavailable", { status: 503 });
  }
  if (approved !== true) return notFound();

  try {
    const today = toLocal(new Date()).day;
    const events = await listEvents(addDays(today, -90), addDays(today, 730));
    return new Response(toIcs(events), {
      headers: {
        "Content-Type": "text/calendar; charset=utf-8",
        "Cache-Control": "private, no-store",
        "X-Robots-Tag": "noindex",
      },
    });
  } catch (error) {
    console.error(error);
    return new Response("Temporarily unavailable", { status: 503 });
  }
}
