import { requireAdmin } from "@/lib/auth";
import type { Account } from "@/lib/finances";
import FinanceMemberForm from "@/components/FinanceMemberForm";

export default async function NewFinanceMemberPage() {
  const { supabase } = await requireAdmin();
  const { data: accounts, error } = await supabase
    .from("profiles")
    .select("id, full_name, email")
    .order("full_name", { ascending: true })
    .returns<Account[]>();
  if (error) throw new Error("Could not load the accounts");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add a member</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <FinanceMemberForm accounts={accounts} />
      </div>
    </div>
  );
}
