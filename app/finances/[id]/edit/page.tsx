import { notFound } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import type { Account, FinanceMember } from "@/lib/finances";
import FinanceMemberForm from "@/components/FinanceMemberForm";
import { deleteFinanceMember } from "../../actions";

export default async function EditFinanceMemberPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase } = await requireAdmin();

  const { data: member } = await supabase
    .from("finance_members")
    .select("*")
    .eq("id", id)
    .maybeSingle<FinanceMember>();
  if (!member) notFound();

  // Every account is listed, not only approved ones, so that saving never drops
  // a connection to an account that is waiting for approval.
  const { data: accounts, error } = await supabase
    .from("profiles")
    .select("id, full_name, email")
    .order("full_name", { ascending: true })
    .returns<Account[]>();
  if (error) throw new Error("Could not load the accounts");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Change name or account</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <FinanceMemberForm member={member} accounts={accounts} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Remove this member</summary>
        <form action={deleteFinanceMember.bind(null, member.id)} className="mt-3">
          <p className="mb-3 break-words">
            This permanently deletes {member.full_name}&apos;s finance page, including every
            year&apos;s contribution. Their sign-in account and directory entry stay.
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, remove
          </button>
        </form>
      </details>
    </div>
  );
}
