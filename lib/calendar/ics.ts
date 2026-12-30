import { addDays, type CalendarEvent } from "./dates";

const escape = (text: string) =>
  text
    .replace(/\\/g, "\\\\")
    .replace(/\r\n|\r|\n/g, "\\n")
    .replace(/[;,]/g, "\\$&");

// Lines may be at most 75 bytes; longer ones continue after a space.
function fold(line: string): string {
  let out = "";
  let bytes = 0;
  for (const char of line) {
    const size = Buffer.byteLength(char);
    if (bytes + size > 75) {
      out += "\r\n ";
      bytes = 1;
    }
    out += char;
    bytes += size;
  }
  return out;
}

const stamp = (iso: string) => iso.replace(/[-:]|\.\d{3}/g, "");
const compact = (day: string) => day.replace(/-/g, "");

export function toIcs(events: CalendarEvent[], now = new Date()): string {
  const lines = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Lone Rock Ranch//Family Calendar//EN",
    "CALSCALE:GREGORIAN",
    "METHOD:PUBLISH",
    "X-WR-CALNAME:Lone Rock Ranch",
    "REFRESH-INTERVAL;VALUE=DURATION:PT1H",
    "X-PUBLISHED-TTL:PT1H",
  ];
  for (const event of events) {
    lines.push(
      "BEGIN:VEVENT",
      `UID:${event.id}@lonerockranch.org`,
      `DTSTAMP:${stamp(now.toISOString())}`,
      ...(event.startsAt && event.endsAt
        ? [`DTSTART:${stamp(event.startsAt)}`, `DTEND:${stamp(event.endsAt)}`]
        : [
            `DTSTART;VALUE=DATE:${compact(event.firstDay)}`,
            `DTEND;VALUE=DATE:${compact(addDays(event.lastDay, 1))}`,
          ]),
      `SUMMARY:${escape(event.title)}`,
      ...(event.notes ? [`DESCRIPTION:${escape(event.notes)}`] : []),
      "END:VEVENT"
    );
  }
  lines.push("END:VCALENDAR");
  return lines.map(fold).join("\r\n") + "\r\n";
}
