import Link from "next/link";
import { headers } from "next/headers";
import { requireAdmin } from "@/lib/auth";
import type { RanchAccount } from "@/lib/budget";
import { TIME_ZONE } from "@/lib/calendar/dates";
import { explainXeroError, loadChoices, loadConnection, missingSettings } from "@/lib/xero";
import CopyBox from "@/components/CopyBox";
import { XeroChoices, XeroUpdateButton } from "@/components/XeroForms";

const PROBLEMS: Record<string, string> = {
  expired: "That took too long or was opened in another window. Please connect again.",
  declined: "Xero didn't give permission. Please connect again, and choose to allow access.",
  failed:
    "Xero couldn't finish connecting. Check the client ID and secret in Vercel, then try again.",
};

const when = new Intl.DateTimeFormat("en-US", {
  timeZone: TIME_ZONE,
  dateStyle: "medium",
  timeStyle: "short",
});

export const maxDuration = 60;

export default async function XeroPage({
  searchParams,
}: {
  searchParams: Promise<{ result?: string }>;
}) {
  const { supabase } = await requireAdmin();
  const { result } = await searchParams;
  const missing = missingSettings();
  const host = (await headers()).get("host") ?? "";
  const redirectAddress = `${host.startsWith("localhost") ? "http" : "https"}://${host}/admin/xero/callback`;

  let connection: Awaited<ReturnType<typeof loadConnection>> = null;
  let choices: Awaited<ReturnType<typeof loadChoices>> | null = null;
  let ranchAccounts: RanchAccount[] = [];
  let problem = "";
  if (!missing.length) {
    try {
      connection = await loadConnection();
      if (connection) {
        choices = await loadChoices(connection);
        const { data, error } = await supabase
          .from("ranch_accounts")
          .select("*")
          .order("position", { ascending: true })
          .returns<RanchAccount[]>();
        if (error) throw error;
        ranchAccounts = data;
      }
    } catch (error) {
      console.error(error);
      problem = explainXeroError(error);
    }
  }
  const working = connection && choices && !problem;

  return (
    <div className="mx-auto max-w-2xl px-4 py-10">
      <h1 className="text-2xl font-bold text-ranch-green">Xero connection</h1>
      <Link href="/finances" className="text-sm text-gray-500 underline">
        Back to finances
      </Link>

      <div className="mt-6 flex flex-col gap-4 rounded-2xl bg-white p-6 text-sm shadow">
        {result && PROBLEMS[result] && (
          <p role="alert" className="text-red-600">{PROBLEMS[result]}</p>
        )}
        {problem && (
          <p role="alert" className="text-red-600">{problem}</p>
        )}

        {missing.length > 0 ? (
          <p>
            Not set up yet. This build can&apos;t see {missing.join(", ")}. Add what&apos;s missing
            in Vercel for Production and Preview, then redeploy.
          </p>
        ) : (
          <>
            {connection ? (
              <div>
                <p>
                  Connected to <strong>{connection.org_name}</strong>. The site can only look, and
                  can&apos;t change anything in Xero.
                </p>
                <p className="text-gray-500">
                  {connection.synced_at
                    ? `Last updated ${when.format(new Date(connection.synced_at))}. `
                    : "No figures copied yet. "}
                  Updates by itself every night on the live site.
                </p>
                {!problem && connection.last_error && (
                  <p className="text-red-600">Last update failed: {connection.last_error}</p>
                )}
              </div>
            ) : (
              !problem && (
                <>
                  <p>Ready to connect.</p>
                  <CopyBox
                    label="Xero must have this redirect address saved first"
                    value={redirectAddress}
                  />
                </>
              )
            )}
            {working && connection!.synced_at && <XeroUpdateButton />}
            {/* A plain link, so the site never opens it ahead of time. */}
            <a
              href="/admin/xero/connect"
              className={
                working
                  ? "text-gray-500 underline"
                  : "self-start rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
              }
            >
              {connection ? "Connect again" : "Connect Xero"}
            </a>
          </>
        )}
      </div>

      {working && (
        <section className="mt-4 rounded-2xl bg-white p-6 text-sm shadow">
          <h2 className="mb-1 font-bold text-ranch-brown">Where each figure comes from</h2>
          <p className="mb-4 text-gray-500">
            Spending by category always comes from Xero once you save this. Members see only the
            totals.
          </p>
          <XeroChoices
            ranchAccounts={ranchAccounts.map((a) => ({
              id: a.id,
              name: a.name,
              xeroId: a.xero_account_id ?? null,
            }))}
            xeroAccounts={choices!.accounts}
            budgets={choices!.budgets}
            budgetId={connection!.budget_id}
          />
        </section>
      )}
    </div>
  );
}
