import "server-only";
import { toLocal } from "@/lib/calendar/dates";
import { MAX_CATEGORY, sum } from "@/lib/budget";
import { createServiceClient } from "@/lib/supabase/service";

// The site only ever reads from Xero: every permission it asks for is a
// ".read" one, so Xero itself refuses any change.
const SCOPES = [
  "offline_access", // keeps working after the admin leaves
  "accounting.settings.read", // names of the accounts
  "accounting.reports.banksummary.read",
  "accounting.reports.profitandloss.read",
  "accounting.budgets.read",
].join(" ");

const TOKEN_URL = "https://identity.xero.com/connect/token";
const API = "https://api.xero.com/api.xro/2.0";

export type XeroConnection = {
  tenant_id: string;
  org_name: string;
  refresh_token: string;
  access_token: string;
  access_expires_at: string;
  budget_id: string | null;
  attempted_at: string | null;
  synced_at: string | null;
  last_error: string | null;
};

// Names of the Vercel settings this build can't see.
export function missingSettings(): string[] {
  return ["XERO_CLIENT_ID", "XERO_CLIENT_SECRET", "SUPABASE_SECRET_KEY"].filter(
    (name) => !process.env[name]?.trim()
  );
}

// A failure with a message that is safe to show to an admin. It never includes
// Xero's full answer, which can hold figures.
export class XeroError extends Error {}

export function explainXeroError(error: unknown): string {
  return error instanceof XeroError
    ? error.message
    : "Something went wrong while updating from Xero. Please try again.";
}

function database() {
  const db = createServiceClient();
  if (!db) throw new XeroError("SUPABASE_SECRET_KEY is missing in Vercel.");
  return db;
}

// Null when Xero isn't connected yet.
export async function loadConnection(): Promise<XeroConnection | null> {
  const { data, error } = await database()
    .from("xero_connection")
    .select("*")
    .maybeSingle<XeroConnection>();
  if (error) {
    console.error(error.code);
    if (error.code === "PGRST205")
      throw new XeroError("The one-time Xero step in Supabase still needs to be run.");
    throw new XeroError(
      "The site couldn't open its Xero settings in Supabase. Check SUPABASE_SECRET_KEY in Vercel."
    );
  }
  return data;
}

async function updateConnection(values: Partial<XeroConnection>) {
  const { error } = await database().from("xero_connection").update(values).eq("id", true);
  if (error) {
    console.error(error.code);
    throw new XeroError("The Xero connection could not be saved in Supabase.");
  }
}

export function authorizeUrl(redirectUri: string, state: string): string {
  const url = new URL("https://login.xero.com/identity/connect/authorize");
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: process.env.XERO_CLIENT_ID!.trim(),
    redirect_uri: redirectUri,
    scope: SCOPES,
    state,
  }).toString();
  return url.toString();
}

async function requestTokens(params: Record<string, string>) {
  const id = process.env.XERO_CLIENT_ID?.trim();
  const secret = process.env.XERO_CLIENT_SECRET?.trim();
  if (!id || !secret) throw new XeroError("The Xero settings are missing in Vercel.");
  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { Authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}` },
    body: new URLSearchParams(params),
    cache: "no-store",
  });
  const body = await response.json().catch(() => null);
  if (!response.ok || !body?.access_token || !body.refresh_token) {
    const reason = typeof body?.error === "string" ? body.error : "";
    console.error("Xero sign-in failed", response.status, reason);
    if (reason === "invalid_client")
      throw new XeroError(
        "Xero didn't accept the client ID and secret. Check XERO_CLIENT_ID and XERO_CLIENT_SECRET in Vercel."
      );
    if (reason === "invalid_grant")
      throw new XeroError("Xero's permission has ended or was removed. Please connect again.");
    throw new XeroError(`Xero refused the sign-in (${response.status}). Please try again later.`);
  }
  return {
    access_token: body.access_token as string,
    refresh_token: body.refresh_token as string,
    access_expires_at: new Date(Date.now() + (body.expires_in - 60) * 1000).toISOString(),
  };
}

async function getJson(url: string, accessToken: string, tenantId?: string) {
  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
      ...(tenantId && { "xero-tenant-id": tenantId }),
    },
    cache: "no-store",
  });
  if (!response.ok) {
    const what = new URL(url).pathname.split("/").slice(3).join(" ") || "connections";
    console.error("Xero request failed", what, response.status);
    if (response.status === 401 || response.status === 403)
      throw new XeroError(
        `Xero didn't let the site read what it needs (${what}, ${response.status}). Please connect again.`
      );
    if (response.status === 429)
      throw new XeroError("Xero's limit on requests was reached. Please try again later.");
    throw new XeroError(`Xero couldn't answer (${what}, ${response.status}). Please try again later.`);
  }
  return response.json();
}

// Finishes connecting, with the one-time code that Xero sends back.
export async function connect(code: string, redirectUri: string) {
  const tokens = await requestTokens({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
  });
  const orgs: { tenantId: string; tenantName: string; tenantType: string; updatedDateUtc: string }[] =
    await getJson("https://api.xero.com/connections", tokens.access_token);
  // The one chosen just now is the one updated last.
  const org = orgs
    .filter((o) => o.tenantType === "ORGANISATION")
    .sort((a, b) => b.updatedDateUtc.localeCompare(a.updatedDateUtc))[0];
  if (!org) throw new XeroError("No Xero organization was chosen. Please connect again.");

  const before = await loadConnection();
  const { error } = await database()
    .from("xero_connection")
    .upsert({
      id: true,
      tenant_id: org.tenantId,
      org_name: org.tenantName,
      ...tokens,
      // A different organization has different budgets.
      budget_id: before?.tenant_id === org.tenantId ? before.budget_id : null,
      last_error: null,
    });
  if (error) {
    console.error(error.code);
    throw new XeroError("The Xero connection could not be saved in Supabase.");
  }
}

type Get = (path: string, params?: Record<string, string>) => Promise<any>;

// Xero replaces the refresh token each time it is used, so the new one is saved
// before anything else happens.
async function reader(connection: XeroConnection): Promise<Get> {
  let accessToken = connection.access_token;
  if (new Date(connection.access_expires_at).getTime() < Date.now()) {
    const tokens = await requestTokens({
      grant_type: "refresh_token",
      refresh_token: connection.refresh_token,
    });
    await updateConnection(tokens);
    accessToken = tokens.access_token;
  }
  return (path, params) =>
    getJson(
      `${API}/${path}${params ? `?${new URLSearchParams(params)}` : ""}`,
      accessToken,
      connection.tenant_id
    );
}

type Cell = { Value?: string; Attributes?: { Id?: string; Value?: string }[] };
type ReportRow = { RowType?: string; Cells?: Cell[]; Rows?: ReportRow[] };

// Every report line about one account: its Xero ID, name, and figures.
function reportLines(rows: ReportRow[] = [], idName: string): { id: string; cells: string[] }[] {
  return rows.flatMap((row) => {
    if (row.Rows) return reportLines(row.Rows, idName);
    const id = row.Cells?.[0]?.Attributes?.find(
      (a) => a.Id?.toLowerCase() === idName.toLowerCase()
    )?.Value;
    return row.RowType === "Row" && id ? [{ id, cells: row.Cells!.map((c) => c.Value ?? "") }] : [];
  });
}

// A figure that can't be read must stop the update, not count as zero.
function readAmount(text: string | undefined): number {
  const amount = Number(text?.replace(/,/g, "") || NaN);
  if (!Number.isFinite(amount))
    throw new XeroError("Xero's report wasn't in the expected form, so nothing was changed.");
  return amount;
}

export type BankAccount = { id: string; name: string; balance: number };

async function bankAccounts(get: Get, day: string): Promise<BankAccount[]> {
  const report = (
    await get("Reports/BankSummary", { fromDate: `${day.slice(0, 7)}-01`, toDate: day })
  ).Reports[0];
  const header: string[] =
    report.Rows.find((r: ReportRow) => r.RowType === "Header")?.Cells.map((c: Cell) => c.Value) ??
    [];
  const closing = header.findIndex((title) => /closing balance/i.test(title ?? ""));
  return reportLines(report.Rows, "accountID").map(({ id, cells }) => ({
    id,
    name: cells[0],
    balance: readAmount(cells[closing]),
  }));
}

export type XeroBudget = { id: string; name: string };

// Only whole-ranch budgets, not ones for a single tracking category.
async function budgets(get: Get): Promise<XeroBudget[]> {
  const { Budgets } = await get("Budgets");
  return (Budgets ?? [])
    .filter((b: any) => b.Type === "OVERALL")
    .map((b: any) => ({ id: b.BudgetID, name: b.Description || "Overall Budget" }));
}

// What there is to choose from on the settings page.
export async function loadChoices(connection: XeroConnection) {
  const get = await reader(connection);
  const [accounts, budgetList] = await Promise.all([
    bankAccounts(get, toLocal(new Date()).day),
    budgets(get),
  ]);
  return { accounts, budgets: budgetList };
}

// One year's spending and budget for each of Xero's expense accounts.
async function yearFigures(
  get: Get,
  expenseAccounts: Map<string, string>,
  budgetId: string | null,
  year: number,
  today: string
) {
  const from = `${year}-01-01`;
  const yearEnd = `${year}-12-31`;
  const [report, budget] = await Promise.all([
    get("Reports/ProfitAndLoss", {
      fromDate: from,
      toDate: today < yearEnd ? today : yearEnd,
      standardLayout: "true",
      paymentsOnly: "true", // counts bills when they are paid
    }),
    budgetId ? get(`Budgets/${budgetId}`, { DateFrom: from, DateTo: yearEnd }) : null,
  ]);

  const spent = new Map<string, number[]>();
  for (const { id, cells } of reportLines(report.Reports[0].Rows, "account"))
    if (expenseAccounts.has(id)) spent.set(id, [...(spent.get(id) ?? []), readAmount(cells[1])]);

  const budgeted = new Map<string, number>();
  for (const line of budget?.Budgets?.[0]?.BudgetLines ?? []) {
    if (!expenseAccounts.has(line.AccountID)) continue;
    const months = (line.BudgetBalances ?? []).filter((b: any) =>
      String(b.Period).startsWith(`${year}-`)
    );
    budgeted.set(line.AccountID, sum(months.map((b: any) => Number(b.Amount))));
  }

  return {
    year,
    categories: [...expenseAccounts]
      .map(([id, name]) => ({
        id,
        name,
        spent: sum(spent.get(id) ?? []),
        budget: budgeted.get(id) ?? null,
      }))
      .filter((c) => c.spent || c.budget),
  };
}

// Copies the latest figures from Xero into the site. Last year is included
// because its last entries are often made after New Year.
export async function syncXero() {
  const connection = await loadConnection();
  if (!connection) throw new XeroError("Xero isn't connected yet.");

  try {
    const get = await reader(connection);
    const today = toLocal(new Date()).day;
    const year = Number(today.slice(0, 4));

    const [accounts, chart] = await Promise.all([bankAccounts(get, today), get("Accounts")]);
    const expenseAccounts = new Map<string, string>(
      chart.Accounts.filter((a: any) => a.Class === "EXPENSE").map((a: any) => [
        a.AccountID,
        String(a.Name).trim().slice(0, MAX_CATEGORY),
      ])
    );
    const years = [
      await yearFigures(get, expenseAccounts, connection.budget_id, year - 1, today),
      await yearFigures(get, expenseAccounts, connection.budget_id, year, today),
    ];

    const { error } = await database().rpc("save_xero_figures", {
      p_day: today,
      p_accounts: accounts.map(({ id, balance }) => ({ id, balance })),
      p_years: years,
    });
    if (error) {
      console.error(error.code);
      throw new XeroError("The figures from Xero could not be saved in Supabase.");
    }
    await updateConnection({ synced_at: new Date().toISOString(), last_error: null });
  } catch (error) {
    await updateConnection({ last_error: explainXeroError(error) }).catch(() => {});
    throw error;
  }
}

// True at most once every 12 hours, so opening the nightly address over and
// over can't use up Xero's daily limit.
export async function claimNightlyTurn(): Promise<boolean> {
  const cutoff = new Date(Date.now() - 12 * 3600 * 1000).toISOString();
  const { data, error } = await database()
    .from("xero_connection")
    .update({ attempted_at: new Date().toISOString() })
    .eq("id", true)
    .or(`attempted_at.is.null,attempted_at.lt.${cutoff}`)
    .select("id");
  if (error) throw new XeroError("The Xero connection could not be opened.");
  return data.length > 0;
}

export async function setBudget(budgetId: string | null) {
  await updateConnection({ budget_id: budgetId });
}
