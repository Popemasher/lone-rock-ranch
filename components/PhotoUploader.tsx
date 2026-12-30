"use client";
/* eslint-disable @next/next/no-img-element */

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { addPhoto } from "@/app/photos/actions";
import { BUCKET, countPhotos, MAX_ORIGINAL_BYTES, photoPath, type Size } from "@/lib/photos/photos";
import { prepare, type Prepared } from "@/lib/photos/prepare";
import { saveOriginal } from "@/lib/photos/original";
import PhotoFields from "@/components/PhotoFields";

const MOST_AT_ONCE = 50;

type Item = {
  id: string;
  file: File;
  prepared: Prepared | null;
  preview: string;
  caption: string;
  people: string;
  takenOn: string;
  onSite: boolean;
  problem: string;
  note: string;
};

export default function PhotoUploader({
  albumId,
  keepOriginals,
}: {
  albumId: string;
  keepOriginals: boolean;
}) {
  const router = useRouter();
  const [items, setItems] = useState<Item[]>([]);
  const [busy, setBusy] = useState<"" | "reading" | "adding">("");
  const [message, setMessage] = useState("");
  const [accept, setAccept] = useState("image/*");

  // Apple's browsers turn iPhone photos into ordinary ones by themselves, but
  // do the opposite if a page asks for HEIC. Others need HEIC to be named.
  useEffect(() => {
    if (!navigator.vendor.startsWith("Apple")) setAccept("image/*,.heic,.heif");
  }, []);

  useEffect(() => {
    if (busy !== "adding") return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [busy]);

  const previews = useRef<string[]>([]);
  useEffect(() => {
    const made = previews.current;
    return () => made.forEach((url) => URL.revokeObjectURL(url));
  }, []);

  const change = (id: string, changes: Partial<Item>) =>
    setItems((now) => now.map((item) => (item.id === id ? { ...item, ...changes } : item)));

  async function choose(files: File[]) {
    const room = MOST_AT_ONCE - items.length;
    setMessage(
      files.length > room
        ? `You can add up to ${MOST_AT_ONCE} photos at a time. The rest were left out.`
        : ""
    );
    const added = files.slice(0, room).map(
      (file): Item => ({
        id: crypto.randomUUID(),
        file,
        prepared: null,
        preview: "",
        caption: "",
        people: "",
        takenOn: "",
        onSite: false,
        problem: file.type.startsWith("video/") ? "Videos can't be added yet." : "",
        note: "",
      })
    );
    setItems((now) => [...now, ...added]);
    setBusy("reading");
    // One at a time, because phones run out of memory with several open.
    for (const { id, file, problem } of added) {
      if (problem) continue;
      try {
        const prepared = await prepare(file);
        const preview = URL.createObjectURL(prepared.thumb);
        previews.current.push(preview);
        setItems((now) =>
          now.map((item) =>
            item.id === id
              ? { ...item, prepared, preview, takenOn: item.takenOn || prepared.takenOn }
              : item
          )
        );
      } catch {
        change(id, { problem: "This file couldn't be opened as a photo." });
      }
    }
    setBusy("");
  }

  async function add() {
    setBusy("adding");
    setMessage("");
    const storage = createClient().storage.from(BUCKET);
    let failed = 0;
    let originalsMissing = 0;

    for (const item of items) {
      const { prepared } = item;
      if (!prepared) continue;
      if (!item.onSite) {
        change(item.id, { problem: "", note: "Adding..." });
        try {
          for (const size of ["full", "thumb"] satisfies Size[]) {
            const { error } = await storage.upload(photoPath(item.id, size), prepared[size], {
              contentType: "image/jpeg",
            });
            // A second try can find that the first one got through.
            if (error && !/already exists/i.test(error.message)) throw error;
          }
          const { error } = await addPhoto({
            id: item.id,
            albumId,
            width: prepared.width,
            height: prepared.height,
            caption: item.caption,
            people: item.people,
            takenOn: item.takenOn,
          });
          if (error) {
            failed++;
            change(item.id, { problem: error, note: "" });
            continue;
          }
          item.onSite = true;
          change(item.id, { onSite: true });
        } catch {
          failed++;
          change(item.id, { problem: "This photo didn't go through.", note: "" });
          continue;
        }
      }

      if (keepOriginals && item.file.size > MAX_ORIGINAL_BYTES) {
        originalsMissing++;
        change(item.id, { note: "On the site. The original is too large to keep a copy of." });
      } else if (keepOriginals) {
        const show = (fraction: number) =>
          change(item.id, { note: `Saving the original, ${Math.round(fraction * 100)}%` });
        show(0);
        if (await saveOriginal(item.file, item.id, show)) {
          change(item.id, { note: "Added" });
        } else {
          originalsMissing++;
          change(item.id, { note: "On the site, but the full-size original wasn't saved." });
        }
      } else {
        change(item.id, { note: "Added" });
      }
    }

    if (!failed && !originalsMissing) {
      router.push(`/photos/${albumId}`);
      return;
    }
    // What went through is finished with. Only the rest stays for another try.
    setMessage(
      [
        failed && `${countPhotos(failed)} didn't go through. Please try again.`,
        originalsMissing &&
          `${countPhotos(originalsMissing)} went on the site without the full-size original. Keep your own copy. You can also send the original later: open the photo and choose Edit.`,
      ]
        .filter(Boolean)
        .join(" ")
    );
    setBusy("");
  }

  const ready = items.filter((item) => item.prepared && !item.onSite).length;

  return (
    <div className="flex flex-col gap-4">
      <div className="rounded-lg bg-white p-4 text-sm shadow">
        <label
          className={`inline-block rounded-lg border border-ranch-green px-3 py-2 font-semibold text-ranch-green focus-within:ring-2 ${
            busy ? "opacity-60" : "cursor-pointer hover:bg-green-50"
          }`}
        >
          {items.length ? "Choose more" : "Choose photos"}
          <input
            type="file"
            multiple
            accept={accept}
            disabled={busy !== ""}
            onChange={(event) => {
              const files = [...(event.target.files ?? [])];
              event.target.value = "";
              if (files.length) choose(files);
            }}
            className="sr-only"
          />
        </label>
        <p className="mt-2 text-gray-500">
          Everyone approved on this site can see them. Location details are left off the copies
          shown here.{" "}
          {keepOriginals
            ? "The full-size originals, with their details, are kept in the ranch's Google Drive."
            : "The site keeps a smaller copy, so please hold on to your full-size photos."}
        </p>
      </div>

      {items.length > 0 && (
        <ul className="divide-y divide-gray-200 rounded-lg bg-white shadow">
          {items.map((item) => (
            <li key={item.id} className="flex gap-3 p-3">
              <div className="w-20 shrink-0 sm:w-24">
                {item.preview ? (
                  <img
                    src={item.preview}
                    alt={item.file.name}
                    className="aspect-square w-full rounded object-cover"
                  />
                ) : (
                  <div className="flex aspect-square items-center justify-center break-all rounded bg-gray-100 p-1 text-center text-xs text-gray-500">
                    {item.problem ? item.file.name.slice(-30) : "Opening..."}
                  </div>
                )}
                {!busy && !item.onSite && (
                  <button
                    type="button"
                    onClick={() => setItems((now) => now.filter(({ id }) => id !== item.id))}
                    className="mt-1 text-xs text-gray-500 underline"
                  >
                    Remove
                  </button>
                )}
              </div>
              <div className="min-w-0 flex-1">
                {(item.prepared || !item.problem) && (
                  <PhotoFields
                    values={item}
                    disabled={busy === "adding" || item.onSite}
                    onChange={(name, value) => change(item.id, { [name]: value })}
                  />
                )}
                {item.problem && <p className="mt-1 text-sm text-red-600">{item.problem}</p>}
                {item.note && <p className="mt-1 text-sm text-ranch-green">{item.note}</p>}
              </div>
            </li>
          ))}
        </ul>
      )}

      {message && (
        <p role="alert" className="text-sm text-red-600">
          {message}
        </p>
      )}
      <div className="flex items-center gap-4">
        {ready > 0 && (
          <button
            type="button"
            onClick={add}
            disabled={busy !== ""}
            className="rounded-lg bg-ranch-green px-4 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
          >
            {busy === "adding"
              ? "Adding, please keep this page open..."
              : busy === "reading"
                ? "Opening your photos..."
                : `Add ${countPhotos(ready)}`}
          </button>
        )}
        {busy !== "adding" && (
          <Link href={`/photos/${albumId}`} className="text-sm text-gray-500 underline">
            {items.some((item) => item.onSite) ? "Go to the album" : "Cancel"}
          </Link>
        )}
      </div>
    </div>
  );
}
