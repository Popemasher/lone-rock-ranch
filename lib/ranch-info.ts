// The sections of the Ranch Info page, in the order they are shown. The keys match
// the rows added in supabase/ranch-info.sql. The hints are shown only to admins.
//
// This repository is public. The real details are typed in on the site and live
// only in the database: never put codes, passwords, addresses or phone numbers here.
export const SECTIONS = [
  {
    key: "address",
    name: "Where to send help",
    hint: "The ranch's address, how to describe the location to 911, and a Google Maps link",
    urgent: true,
  },
  {
    key: "hospital",
    name: "Nearest hospital",
    hint: "Name, address, phone number, how long the drive takes, and a Google Maps link",
    urgent: true,
  },
  {
    key: "contacts",
    name: "Who to call",
    hint: "One per line, such as neighbors, caretaker, fire, sheriff, vet, plumber and power company",
    urgent: true,
  },
  {
    key: "safety",
    name: "Emergency supplies and shut-offs",
    hint: "Where to find the first aid kit, fire extinguishers, and the water, gas and power shut-offs",
    urgent: true,
  },
  {
    key: "directions",
    name: "Directions",
    hint: "How to get there, where GPS goes wrong, road conditions, and a Google Maps link",
    urgent: false,
  },
  {
    key: "gate",
    name: "Gate and keys",
    hint: "Gate code, where the keys are, and whether to leave the gate open or closed",
    urgent: false,
  },
  {
    key: "wifi",
    name: "Wi-Fi and phone",
    hint: "Network name, password, and where cell phones work",
    urgent: false,
  },
  {
    key: "opening",
    name: "Opening the house",
    hint: "The steps when you arrive, one per line",
    urgent: false,
  },
  {
    key: "closing",
    name: "Closing the house",
    hint: "The steps before you leave, one per line",
    urgent: false,
  },
  {
    key: "other",
    name: "Good to know",
    hint: "Anything else, such as trash, pets and house rules",
    urgent: false,
  },
] as const;

export type Section = (typeof SECTIONS)[number];

export type RanchInfo = { key: string; body: string; updated_at: string };

// This limit matches the check in supabase/ranch-info.sql.
export const MAX_BODY = 5000;

export type TextPart = { text: string; href?: string; map?: boolean };

const LINKS =
  /(https?:\/\/[^\s<>"]+)|(?<![\d-])((?:\+?1[-. ]?)?(?:\(\d{3}\) ?|\d{3}[-. ])\d{3}[-. ]\d{4})(?![\d-])/gi;

// Splits text so that web addresses and US phone numbers can be tapped.
export function linkParts(text: string): TextPart[] {
  const parts: TextPart[] = [];
  let end = 0;
  for (const match of text.matchAll(LINKS)) {
    let found = match[0];
    let href: string;
    let map = false;
    if (match[1]) {
      // Punctuation after an address usually belongs to the sentence.
      found = found.replace(/[.,;:!?'\]]+$/, "");
      if (!found.includes("(")) found = found.replace(/[).,;:!?']+$/, "");
      if (!URL.canParse(found)) continue;
      href = found;
      map = isMap(new URL(found));
    } else {
      href = `tel:+1${found.replace(/\D/g, "").slice(-10)}`;
    }
    if (match.index > end) parts.push({ text: text.slice(end, match.index) });
    parts.push({ text: found, href, map });
    end = match.index + found.length;
  }
  if (end < text.length) parts.push({ text: text.slice(end) });
  return parts;
}

function isMap({ hostname, pathname }: URL): boolean {
  return (
    ["maps.app.goo.gl", "maps.google.com", "maps.apple.com", "maps.apple"].includes(hostname) ||
    (hostname === "goo.gl" && pathname.startsWith("/maps")) ||
    (/^(www\.)?google\.com$/.test(hostname) && pathname.startsWith("/maps"))
  );
}
