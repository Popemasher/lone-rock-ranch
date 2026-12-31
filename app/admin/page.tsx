import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { approveMember, rejectMember } from "./actions";
import LogoutButton from "@/components/LogoutButton";
import Link from "next/link";

export default async function AdminPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) redirect("/login");

  const { data: myProfile } = await supabase
    .from("profiles")
    .select("is_admin, status")
    .eq("id", user.id)
    .single();

  if (!myProfile?.is_admin || myProfile.status !== "approved")
    redirect("/dashboard");

  const { data: pendingMembers } = await supabase
    .from("profiles")
    .select("id, full_name, email, created_at")
    .eq("status", "pending")
    .order("created_at", { ascending: true });

  const { data: allMembers } = await supabase
    .from("profiles")
    .select("id, full_name, email, status")
    .neq("status", "pending")
    .order("full_name", { ascending: true });

  return (
    <div className="mx-auto max-w-3xl px-4 py-10">
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">
            Member Approvals
          </h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          <Link href="/admin/google-drive" className="text-sm text-gray-500 underline">
            Photo storage
          </Link>
          <Link href="/admin/xero" className="text-sm text-gray-500 underline">
            Xero
          </Link>
          <LogoutButton />
        </div>
      </div>

      <section className="mb-10 rounded-2xl bg-white p-6 shadow">
        <h2 className="mb-4 text-lg font-semibold text-ranch-brown">
          Pending Requests {pendingMembers && `(${pendingMembers.length})`}
        </h2>

        {!pendingMembers || pendingMembers.length === 0 ? (
          <p className="text-sm text-gray-500">No pending requests.</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {pendingMembers.map((m) => (
              <li
                key={m.id}
                className="flex items-center justify-between rounded-lg border border-gray-200 p-3"
              >
                <div>
                  <p className="font-medium">{m.full_name || "(no name)"}</p>
                  <p className="text-sm text-gray-500">{m.email}</p>
                </div>
                <div className="flex gap-2">
                  <form action={approveMember.bind(null, m.id)}>
                    <button className="rounded-md bg-ranch-green px-3 py-1.5 text-sm font-semibold text-white hover:bg-green-800">
                      Approve
                    </button>
                  </form>
                  <form action={rejectMember.bind(null, m.id)}>
                    <button className="rounded-md bg-red-500 px-3 py-1.5 text-sm font-semibold text-white hover:bg-red-600">
                      Reject
                    </button>
                  </form>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-2xl bg-white p-6 shadow">
        <h2 className="mb-4 text-lg font-semibold text-ranch-brown">
          All Members
        </h2>
        <ul className="flex flex-col gap-2">
          {allMembers?.map((m) => (
            <li
              key={m.id}
              className="flex items-center justify-between rounded-lg border border-gray-100 p-3"
            >
              <div>
                <p className="font-medium">{m.full_name || "(no name)"}</p>
                <p className="text-sm text-gray-500">{m.email}</p>
              </div>
              <span
                className={`rounded-full px-2 py-1 text-xs font-semibold ${
                  m.status === "approved"
                    ? "bg-green-100 text-green-700"
                    : "bg-red-100 text-red-700"
                }`}
              >
                {m.status}
              </span>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
