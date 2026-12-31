import { notFound } from "next/navigation";
import { requireAdmin } from "@/lib/auth";
import type { Announcement } from "@/lib/announcements";
import AnnouncementForm from "@/components/AnnouncementForm";
import { deleteAnnouncement } from "../../actions";

export default async function EditAnnouncementPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase } = await requireAdmin();

  const { data: announcement } = await supabase
    .from("announcements")
    .select("*")
    .eq("id", id)
    .maybeSingle<Announcement>();
  if (!announcement) notFound();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit announcement</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <AnnouncementForm
          id={announcement.id}
          message={announcement.message}
          showUntil={announcement.show_until ?? ""}
        />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this announcement</summary>
        <form action={deleteAnnouncement.bind(null, announcement.id)} className="mt-3">
          <p className="mb-3">This permanently removes it for everyone.</p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
