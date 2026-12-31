"use client";

import { useRef, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { saveDocument } from "@/app/documents/actions";
import { createClient } from "@/lib/supabase/client";
import {
  ACCEPT,
  BUCKET,
  EARLIEST_MEETING,
  extensionOf,
  filePath,
  fileType,
  LATEST_MEETING,
  MAX_FILE_MB,
  MAX_FILE_NAME,
  MAX_NOTE,
  MAX_TITLE,
  type RanchDocument,
} from "@/lib/documents";
import SaveBar from "@/components/SaveBar";

const inputClass =
  "mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green";

// The form for a document, or for meeting minutes, which also have dates.
export default function DocumentForm({
  document,
  minutes = false,
}: {
  document?: RanchDocument;
  minutes?: boolean;
}) {
  const listPage = minutes ? "/minutes" : "/documents";
  const router = useRouter();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  // Kept between tries, so that trying again neither sends the file twice nor
  // adds the document twice.
  const newId = useRef("");
  const sent = useRef<{ file: File; id: string } | null>(null);

  // The file goes straight to storage, because the site's own host refuses
  // anything over 4.5 MB.
  async function send(file: File) {
    if (sent.current?.file === file) return sent.current.id;
    const ext = extensionOf(file.name);
    const id = crypto.randomUUID();
    const { error } = await createClient()
      .storage.from(BUCKET)
      .upload(filePath({ file_id: id, file_ext: ext }), file, {
        contentType: fileType(ext)!.mime,
      });
    if (error) throw error;
    sent.current = { file, id };
    return id;
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const chosen = form.get("file") as File | null;
    const file = chosen?.name ? chosen : null;

    if (!file && !document) return setError("Please choose a file.");
    if (file && !fileType(extensionOf(file.name)))
      return setError("Please choose a PDF, Word, Excel, JPG or PNG file.");
    if (file && file.size > MAX_FILE_MB * 1024 * 1024)
      return setError(`This file is too large. The limit is ${MAX_FILE_MB} MB.`);
    if (file && !file.size) return setError("This file is empty.");
    if (file && file.name.length > MAX_FILE_NAME) return setError("The file's name is too long.");

    setError("");
    setSaving(true);
    try {
      newId.current ||= crypto.randomUUID();
      const result = await saveDocument(
        document?.id ?? newId.current,
        {
          title: String(form.get("title")),
          note: String(form.get("note")),
          meeting: minutes
            ? { date: String(form.get("meeting_date")), next: String(form.get("next_meeting_date")) }
            : null,
        },
        file && { id: await send(file), name: file.name }
      );
      if (!result.error) return router.push(listPage);
      setError(result.error);
    } catch (problem) {
      console.error(problem);
      setError(`${minutes ? "These minutes" : "This document"} didn't go through. Please try again.`);
    }
    setSaving(false);
  }

  return (
    <form onSubmit={save}>
      <div className="flex flex-col gap-4">
        <label className="text-sm font-medium">
          Name
          <input
            name="title"
            required
            maxLength={MAX_TITLE}
            defaultValue={document?.title}
            placeholder={minutes ? "Annual family meeting" : "LLC Operating Agreement"}
            className={inputClass}
          />
        </label>
        {minutes && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="text-sm font-medium">
              Date of the meeting
              <input
                name="meeting_date"
                type="date"
                required
                min={EARLIEST_MEETING}
                max={LATEST_MEETING}
                defaultValue={document?.meeting_date ?? ""}
                className={inputClass}
              />
            </label>
            <label className="text-sm font-medium">
              Next meeting (if known)
              <input
                name="next_meeting_date"
                type="date"
                min={EARLIEST_MEETING}
                max={LATEST_MEETING}
                defaultValue={document?.next_meeting_date ?? ""}
                className={inputClass}
              />
            </label>
          </div>
        )}
        <label className="text-sm font-medium">
          Note (optional)
          <input
            name="note"
            maxLength={MAX_NOTE}
            defaultValue={document?.note}
            placeholder={minutes ? "Not yet approved" : "Unsigned draft"}
            className={inputClass}
          />
        </label>
        <label className="text-sm font-medium">
          {document ? "Replace the file (optional)" : "File"}
          <input
            name="file"
            type="file"
            accept={ACCEPT}
            required={!document}
            className="mt-1 block w-full text-sm font-normal"
          />
          <span className="mt-1 block break-words text-xs font-normal text-gray-500">
            {document
              ? `Now: ${document.file_name}. Choosing a new file permanently removes this one.`
              : `PDF, Word, Excel, JPG or PNG, up to ${MAX_FILE_MB} MB. Every approved member will be able to open it.`}
          </span>
        </label>
      </div>
      <SaveBar saving={saving} error={error} cancelHref={listPage} />
    </form>
  );
}
