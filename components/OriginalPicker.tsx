"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { saveOriginal } from "@/lib/photos/original";
import { MAX_ORIGINAL_BYTES } from "@/lib/photos/photos";

// For a photo whose full-size original didn't make it to Google Drive.
export default function OriginalPicker({ photoId }: { photoId: string }) {
  const router = useRouter();
  const [status, setStatus] = useState("");
  const [sending, setSending] = useState(false);

  async function send(file: File) {
    if (file.size > MAX_ORIGINAL_BYTES) return setStatus("That file is too large to keep.");
    setSending(true);
    setStatus("Sending...");
    const saved = await saveOriginal(file, photoId, (fraction) =>
      setStatus(`Sending, ${Math.round(fraction * 100)}%`)
    );
    setSending(false);
    if (saved) router.refresh();
    else setStatus("That didn't go through. Please try again later.");
  }

  return (
    <label className="block">
      The full-size original isn&apos;t in the ranch&apos;s Google Drive yet. If you still have
      it, choose it here to send it.
      <input
        type="file"
        accept="image/*"
        disabled={sending}
        onChange={(event) => {
          const file = event.target.files?.[0];
          if (file) send(file);
        }}
        className="mt-2 block w-full text-sm"
      />
      {status && (
        <span role="status" className="mt-1 block">
          {status}
        </span>
      )}
    </label>
  );
}
