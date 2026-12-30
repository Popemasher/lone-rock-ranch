import "server-only";
import { createHmac, createSign, timingSafeEqual } from "node:crypto";
import { addDays, TIME_ZONE, toLocal, type CalendarEvent } from "./dates";

// The site reads and writes the ranch's private Google Calendar through a
// Google "service account" that the calendar is shared with. Members never need
// a Google account. Both settings are secrets kept in Vercel, never in this
// public repository.
type Settings = { calendarId: string; email: string; privateKey: string };

// Either the settings or a plain explanation of what is wrong with them, for
// admins. The explanation never includes any part of the values.
function readSettings(): { settings: Settings } | { problem: string } {
  const calendarId = process.env.GOOGLE_CALENDAR_ID?.trim();
  const json = process.env.GOOGLE_SERVICE_ACCOUNT_JSON?.trim();
  const missing = [
    !calendarId && "GOOGLE_CALENDAR_ID",
    !json && "GOOGLE_SERVICE_ACCOUNT_JSON",
  ].filter(Boolean);
  if (!calendarId || !json) {
    const where = process.env.VERCEL_ENV === "preview" ? "Preview" : "Production";
    return {
      problem: `This build can't see ${missing.join(" or ")}. In Vercel, check that the name is exactly right and that ${where} is ticked, then rebuild.`,
    };
  }
  let key;
  try {
    key = JSON.parse(json);
  } catch {
    return {
      problem:
        "GOOGLE_SERVICE_ACCOUNT_JSON is there, but it isn't a complete key file. Paste in everything from the downloaded file, from the first { to the last }.",
    };
  }
  if (typeof key?.client_email !== "string" || typeof key?.private_key !== "string") {
    return {
      problem:
        "GOOGLE_SERVICE_ACCOUNT_JSON is there, but it isn't a service account key file. Use the JSON file downloaded from the service account's Keys page.",
    };
  }
  return { settings: { calendarId, email: key.client_email, privateKey: key.private_key } };
}

export function calendarSettings(): Settings | null {
  const result = readSettings();
  return "settings" in result ? result.settings : null;
}

export function settingsProblem(): string | null {
  const result = readSettings();
  return "problem" in result ? result.problem : null;
}

// What an admin can do about a failed request to Google.
export function explainFailure(error: unknown): string {
  const message = error instanceof Error ? error.message : "";
  if (message.startsWith("Google sign-in failed"))
    return `${message}. Google didn't accept the key file. It may have been deleted, so try making a new one.`;
  if (message === "Google Calendar request failed (404)")
    return `${message}. Check the calendar ID, and that the calendar is shared with the service account's email address.`;
  if (message === "Google Calendar request failed (403)")
    return `${message}. Check that the Google Calendar API is turned on in the same Google project as the service account, and that the calendar is shared with it.`;
  if (message.startsWith("Google Calendar request failed")) return `${message}.`;
  return "The private key in the key file may be damaged, or Google couldn't be reached.";
}

function settingsOrThrow(): Settings {
  const settings = calendarSettings();
  if (!settings) throw new Error("The calendar is not set up");
  return settings;
}

let cachedToken: { value: string; email: string; expires: number } | null = null;

async function accessToken({ email, privateKey }: Settings): Promise<string> {
  if (cachedToken?.email === email && cachedToken.expires > Date.now()) {
    return cachedToken.value;
  }
  const now = Math.floor(Date.now() / 1000);
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const unsigned = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({
    iss: email,
    scope: "https://www.googleapis.com/auth/calendar.events",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  })}`;
  const signature = createSign("RSA-SHA256").update(unsigned).sign(privateKey, "base64url");

  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${unsigned}.${signature}`,
    }),
    cache: "no-store",
  });
  if (!response.ok) throw new Error(`Google sign-in failed (${response.status})`);
  const token = await response.json();
  cachedToken = {
    value: token.access_token,
    email,
    expires: Date.now() + (token.expires_in - 60) * 1000,
  };
  return cachedToken.value;
}

async function callGoogle(path: string, init: RequestInit = {}): Promise<Response> {
  const settings = settingsOrThrow();
  const response = await fetch(
    `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(settings.calendarId)}/events${path}`,
    {
      ...init,
      headers: {
        Authorization: `Bearer ${await accessToken(settings)}`,
        "Content-Type": "application/json",
      },
      cache: "no-store",
    }
  );
  // The response body can hold event details, so only the status is reported.
  if (!response.ok) throw new Error(`Google Calendar request failed (${response.status})`);
  return response;
}

type GoogleTime = { date?: string; dateTime?: string };
type GoogleEvent = {
  id: string;
  status?: string;
  summary?: string;
  description?: string;
  start?: GoogleTime;
  end?: GoogleTime;
  extendedProperties?: { private?: Record<string, string> };
};

// Notes typed into Google Calendar can arrive as HTML. Pages show them as text.
function plainText(html: string): string {
  return html
    .replace(/<br\s*\/?>|<\/(p|div|li)>/gi, "\n")
    .replace(/<\/?[a-z][^>]*>/gi, "")
    .replace(/&nbsp;/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .trim();
}

function toCalendarEvent(event: GoogleEvent): CalendarEvent | null {
  if (event.status === "cancelled" || !event.start || !event.end) return null;
  const base = {
    id: event.id,
    title: event.summary?.trim() || "(No title)",
    notes: plainText(event.description ?? ""),
    addedBy: event.extendedProperties?.private?.siteMember ?? null,
  };
  if (event.start.date && event.end.date) {
    const last = addDays(event.end.date, -1); // Google's end date is exclusive
    return {
      ...base,
      allDay: true,
      startsAt: null,
      endsAt: null,
      firstDay: event.start.date,
      lastDay: last < event.start.date ? event.start.date : last,
      startTime: "",
      endTime: "",
    };
  }
  if (!event.start.dateTime || !event.end.dateTime) return null;
  const startDate = new Date(event.start.dateTime);
  const endDate = new Date(event.end.dateTime);
  const start = toLocal(startDate);
  const end = toLocal(endDate);
  // An event that ends at midnight belongs to the day before.
  const lastDay =
    end.time === "00:00" && end.day > start.day ? addDays(end.day, -1) : end.day;
  return {
    ...base,
    allDay: false,
    startsAt: startDate.toISOString(),
    endsAt: endDate.toISOString(),
    firstDay: start.day,
    lastDay,
    startTime: start.time,
    endTime: end.time,
  };
}

// Events touching any day from firstDay to lastDay, in order.
export async function listEvents(firstDay: string, lastDay: string): Promise<CalendarEvent[]> {
  const events: CalendarEvent[] = [];
  let pageToken: string | undefined;
  do {
    const query = new URLSearchParams({
      // A day of margin on each side covers the time zone difference.
      timeMin: `${addDays(firstDay, -1)}T00:00:00Z`,
      timeMax: `${addDays(lastDay, 2)}T00:00:00Z`,
      timeZone: TIME_ZONE,
      singleEvents: "true", // repeats arrive as separate events
      orderBy: "startTime",
      maxResults: "2500",
    });
    if (pageToken) query.set("pageToken", pageToken);
    const page = await (await callGoogle(`?${query}`)).json();
    for (const item of page.items ?? []) {
      const event = toCalendarEvent(item);
      if (event && event.firstDay <= lastDay && event.lastDay >= firstDay) events.push(event);
    }
    pageToken = page.nextPageToken;
  } while (pageToken);
  return events;
}

export type NewEvent = {
  title: string;
  notes: string;
  firstDay: string;
  lastDay: string;
  startTime: string; // empty for an all-day event
  endTime: string;
};

export async function addEvent(event: NewEvent, member: { id: string; name: string }) {
  const allDay = !event.startTime;
  const time = (day: string, clock: string) => ({
    dateTime: `${day}T${clock}:00`,
    timeZone: TIME_ZONE,
  });
  await callGoogle("", {
    method: "POST",
    body: JSON.stringify({
      summary: event.title,
      description: [event.notes, `Added by ${member.name} on the ranch website`]
        .filter(Boolean)
        .join("\n\n"),
      start: allDay ? { date: event.firstDay } : time(event.firstDay, event.startTime),
      end: allDay ? { date: addDays(event.lastDay, 1) } : time(event.lastDay, event.endTime),
      extendedProperties: { private: { siteMember: member.id } },
    }),
  });
}

// Only events that were added on this site can be removed here: by the member
// who added them, or by an admin.
export async function removeEvent(id: string, memberId: string, isAdmin: boolean) {
  const path = `/${encodeURIComponent(id)}`;
  const event: GoogleEvent = await (await callGoogle(path)).json();
  const addedBy = event.extendedProperties?.private?.siteMember;
  if (!addedBy || (addedBy !== memberId && !isAdmin)) throw new Error("Not authorized");
  await callGoogle(path, { method: "DELETE" });
}

// Calendar apps can't sign in to this site, so each member's subscription link
// carries their id and a signature that can't be guessed.
function sign(memberId: string): string {
  return createHmac("sha256", settingsOrThrow().privateKey)
    .update(`calendar-feed:${memberId}`)
    .digest("base64url");
}

export function feedToken(memberId: string): string {
  return `${memberId}.${sign(memberId)}`;
}

export function memberFromFeedToken(token: string): string | null {
  const [memberId, signature, extra] = token.split(".");
  if (!memberId || !signature || extra !== undefined) return null;
  const given = Buffer.from(signature);
  const expected = Buffer.from(sign(memberId));
  return given.length === expected.length && timingSafeEqual(given, expected) ? memberId : null;
}
