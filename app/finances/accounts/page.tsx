import { requireAdmin } from "@/lib/auth";
import type { RanchAccount } from "@/lib/budget";
import { toLocal } from "@/lib/calendar/dates";
import AccountsForm from "@/components/AccountsForm";

export default async function EditAccountsPage() {
  const { supabase } = await requireAdmin();
  const { data: accounts, error } = await supabase
    .from("ranch_accounts")
    .select("*")
    .order("position", { ascending: true })
    .returns<RanchAccount[]>();
  if (error) throw new Error("Could not load the accounts");

  const fromXero = accounts.filter((a) => a.xero_account_id).map((a) => a.name);

  return (
    <div className="mx-auto max-w-3xl px-4 py-6">
      <h1 className="text-2xl font-bold text-ranch-green">Update balances</h1>
      <p className="my-3 text-sm text-gray-600">
        All approved members see these. Never enter account numbers.
        {fromXero.length > 0 && ` Updated by Xero, so not listed here: ${fromXero.join(", ")}.`}
      </p>
      <AccountsForm accounts={accounts} today={toLocal(new Date()).day} />
    </div>
  );
}
