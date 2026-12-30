"use client";
/* eslint-disable @next/next/no-img-element */

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { formatDay } from "@/lib/calendar/dates";
import type { Photo } from "@/lib/photos/photos";

type ShownPhoto = Photo & { thumb: string; full: string; canEdit: boolean };

const describe = (photo: Photo) => photo.caption || photo.people || "Photo";

export default function PhotoGrid({ photos }: { photos: ShownPhoto[] }) {
  const [index, setIndex] = useState<number | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const touch = useRef<number | null>(null);
  const photo = index === null ? undefined : photos[index];

  useEffect(() => {
    if (photo) dialog.current?.showModal();
    else dialog.current?.close();
  }, [photo]);

  const move = (step: number) =>
    setIndex((now) => (now === null ? now : (now + step + photos.length) % photos.length));

  return (
    <>
      <ul className="grid grid-cols-3 gap-1 sm:grid-cols-4 md:grid-cols-5">
        {photos.map((photo, i) => (
          <li key={photo.id}>
            <button type="button" onClick={() => setIndex(i)} className="block w-full">
              <img
                src={photo.thumb}
                alt={describe(photo)}
                loading="lazy"
                className="aspect-square w-full rounded bg-gray-200 object-cover"
              />
            </button>
          </li>
        ))}
      </ul>

      <dialog
        ref={dialog}
        aria-label="Photo"
        onClose={() => setIndex(null)}
        onKeyDown={(event) => {
          if (event.key === "ArrowLeft") move(-1);
          if (event.key === "ArrowRight") move(1);
        }}
        onTouchStart={(event) => {
          touch.current = event.touches.length === 1 ? event.touches[0].clientX : null;
        }}
        onTouchEnd={(event) => {
          if (touch.current === null) return;
          const moved = event.changedTouches[0].clientX - touch.current;
          touch.current = null;
          if (Math.abs(moved) > 60) move(moved > 0 ? -1 : 1);
        }}
        className="m-0 h-dvh max-h-none w-screen max-w-none bg-black text-white backdrop:bg-black"
      >
        {photo && index !== null && (
          <div className="flex h-full flex-col">
            <div className="flex items-center justify-between px-3 py-2 text-sm">
              <span>
                {index + 1} of {photos.length}
              </span>
              <button
                type="button"
                onClick={() => setIndex(null)}
                className="rounded px-3 py-1 font-semibold hover:bg-white/20"
              >
                Close
              </button>
            </div>
            <div className="relative min-h-0 flex-1">
              <img
                key={photo.id}
                src={photo.full}
                alt={describe(photo)}
                className="h-full w-full object-contain"
              />
              {photos.length > 1 && (
                <>
                  <Arrow label="Previous photo" side="left-0" sign="‹" onClick={() => move(-1)} />
                  <Arrow label="Next photo" side="right-0" sign="›" onClick={() => move(1)} />
                </>
              )}
            </div>
            <div className="max-h-[30dvh] overflow-y-auto px-4 py-3 text-sm">
              {photo.caption && (
                <p className="whitespace-pre-line break-words">{photo.caption}</p>
              )}
              {photo.people && <p className="break-words">With {photo.people}</p>}
              <p className="flex flex-wrap gap-x-4 text-xs text-gray-300">
                {photo.taken_on && (
                  <span>
                    {formatDay(photo.taken_on, {
                      month: "long",
                      day: "numeric",
                      year: "numeric",
                    })}
                  </span>
                )}
                <span>Added by {photo.author_name || "a family member"}</span>
                {photo.canEdit && (
                  <Link href={`/photos/${photo.album_id}/${photo.id}`} className="underline">
                    Edit or delete
                  </Link>
                )}
              </p>
            </div>
          </div>
        )}
      </dialog>
    </>
  );
}

function Arrow({
  label,
  side,
  sign,
  onClick,
}: {
  label: string;
  side: string;
  sign: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      onClick={onClick}
      className={`absolute inset-y-0 ${side} w-14 text-4xl text-white/80 hover:bg-white/10`}
    >
      {sign}
    </button>
  );
}
