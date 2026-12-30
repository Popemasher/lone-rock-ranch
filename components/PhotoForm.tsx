"use client";

import { useActionState } from "react";
import Link from "next/link";
import { savePhoto } from "@/app/photos/actions";
import type { Photo } from "@/lib/photos/photos";
import PhotoFields from "@/components/PhotoFields";

export default function PhotoForm({ photo }: { photo: Photo }) {
  const [state, formAction, saving] = useActionState(
    savePhoto.bind(null, photo.album_id, photo.id),
    {
      error: "",
      values: { caption: photo.caption, people: photo.people, takenOn: photo.taken_on ?? "" },
    }
  );

  return (
    <form action={formAction} className="flex flex-col gap-4">
      <PhotoFields values={state.values} />
      {state.error && (
        <p role="alert" className="text-sm text-red-600">
          {state.error}
        </p>
      )}
      <div className="flex items-center gap-4">
        <button
          type="submit"
          disabled={saving}
          className="rounded-lg bg-ranch-green px-4 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
        >
          {saving ? "Saving..." : "Save"}
        </button>
        <Link href={`/photos/${photo.album_id}`} className="text-sm text-gray-500 underline">
          Cancel
        </Link>
      </div>
    </form>
  );
}
