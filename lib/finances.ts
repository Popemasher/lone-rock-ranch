import { TIME_ZONE } from "@/lib/calendar/dates";

export type FinanceMember = {
  id: string;
  full_name: string;
  email: string | null;
  profile_id: string | null;
  ownership_percent: number | null;
  annual_contribution: number | null;
};

// "name" is the one to show: it has the nickname, if there is one.
export type NamedMember = FinanceMember & { name: string };

export type Contribution = { member_id: string; year: number; amount: number };

export type Account = { id: string; full_name: string | null; email: string };

// These limits match the checks in supabase/finances.sql.
export const MAX_NAME = 200;
export const MAX_EMAIL = 200;
const FIRST_YEAR = 1900;
const LAST_YEAR = 2200;

export function currentYear(): number {
  return Number(
    new Intl.DateTimeFormat("en-US", { timeZone: TIME_ZONE, year: "numeric" }).format(new Date())
  );
}

export function readYear(value: unknown): number | null {
  if (typeof value !== "string" || !/^\d{4}$/.test(value)) return null;
  const year = Number(value);
  return year >= FIRST_YEAR && year <= LAST_YEAR ? year : null;
}

const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });

export function formatMoney(amount: number | null | undefined): string {
  return amount == null ? "Not entered" : dollars.format(amount);
}

export function formatPercent(percent: number | null | undefined): string {
  return percent == null
    ? "Not entered"
    : `${percent.toLocaleString("en-US", { maximumFractionDigits: 4 })}%`;
}

// Reads a typed amount such as "$1,250.50" or "5.5556%". Null means it was left
// blank, and undefined means it can't be used.
export function parseNumber(
  text: string,
  decimals: number,
  max: number
): number | null | undefined {
  const cleaned = text.replace(/[$,%\s]/g, "");
  if (!cleaned) return null;
  if (!/^(\d+\.?\d*|\.\d+)$/.test(cleaned)) return undefined;
  if ((cleaned.split(".")[1] ?? "").length > decimals) return undefined;
  const value = Number(cleaned);
  return value <= max ? value : undefined;
}

export const MAX_AMOUNT = 999_999_999;

// Keeps families together by sorting on the last word of the name.
export function sortByFamily(members: NamedMember[]): NamedMember[] {
  const lastName = (m: NamedMember) => m.name.trim().split(/\s+/).pop()!;
  return [...members].sort(
    (a, b) =>
      lastName(a).localeCompare(lastName(b)) || a.name.localeCompare(b.name)
  );
}

// Like parseNumber, but a leading minus sign is allowed.
export function parseSigned(
  text: string,
  decimals: number,
  max: number
): number | null | undefined {
  const [, minus, rest] = text.trim().match(/^(-?)([^]*)$/)!;
  const value = parseNumber(rest, decimals, max);
  if (!minus) return value;
  return value == null ? undefined : -value;
}
