import { requireAdmin } from "@/lib/auth";
import { DEFAULT_DAYS, today } from "@/lib/announcements";
import { addDays } from "@/lib/calendar/dates";
import AnnouncementForm from "@/components/AnnouncementForm";

export default async function NewAnnouncementPage() {
  await requireAdmin();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add an announcement</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <AnnouncementForm id={null} message="" showUntil={addDays(today(), DEFAULT_DAYS)} />
      </div>
    </div>
  );
}
