"use client";

import { useActionState } from "react";
import { saveAnnouncement, type AnnouncementFormState } from "@/app/announcements/actions";
import { MAX_MESSAGE } from "@/lib/announcements";
import SaveBar from "@/components/SaveBar";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

export default function AnnouncementForm({
  id,
  message,
  showUntil,
}: {
  id: string | null;
  message: string;
  showUntil: string;
}) {
  const initial: AnnouncementFormState = {
    error: "",
    values: { message, show_until: showUntil },
  };
  const [state, formAction, saving] = useActionState(saveAnnouncement.bind(null, id), initial);

  return (
    <form action={formAction}>
      <label className="text-sm font-medium">
        Announcement
        <textarea
          name="message"
          rows={4}
          maxLength={MAX_MESSAGE}
          required
          defaultValue={state.values.message}
          className={inputClass}
        />
      </label>
      <label className="mt-4 block text-sm font-medium">
        Last day to show it
        <input
          type="date"
          name="show_until"
          defaultValue={state.values.show_until}
          className={inputClass}
        />
      </label>
      <p className="mt-1 text-xs text-gray-500">
        Leave the date empty to show it until you delete it.
      </p>
      <SaveBar saving={saving} error={state.error} cancelHref="/announcements" />
    </form>
  );
}
