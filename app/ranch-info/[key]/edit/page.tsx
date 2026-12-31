import { notFound } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import { SECTIONS, type RanchInfo } from "@/lib/ranch-info";
import RanchInfoForm from "@/components/RanchInfoForm";

export default async function EditRanchInfoPage({
  params,
}: {
  params: Promise<{ key: string }>;
}) {
  const { key } = await params;
  const { supabase } = await requireAdmin();

  const section = SECTIONS.find((s) => s.key === key);
  if (!section) notFound();

  // Without the row there is nothing to save to, and an empty form could hide
  // details that merely failed to load.
  const { data: info } = await supabase
    .from("ranch_info")
    .select("key, body, updated_at")
    .eq("key", key)
    .maybeSingle<RanchInfo>();
  if (!info) notFound();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">{section.name}</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <RanchInfoForm section={section} body={info.body} />
      </div>
    </div>
  );
}
