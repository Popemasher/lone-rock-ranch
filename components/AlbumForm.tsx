"use client";

import { useActionState } from "react";
import Link from "next/link";
import { saveAlbum } from "@/app/photos/actions";
import { MAX_ALBUM_TITLE, type Album } from "@/lib/photos/photos";

export default function AlbumForm({ album }: { album?: Album }) {
  const [state, formAction, saving] = useActionState(saveAlbum.bind(null, album?.id ?? null), {
    error: "",
    title: album?.title ?? "",
  });

  return (
    <form action={formAction} className="flex flex-col gap-4">
      <label className="text-sm font-medium">
        Album name
        <input
          name="title"
          required
          maxLength={MAX_ALBUM_TITLE}
          placeholder="Summer 2026"
          defaultValue={state.title}
          className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green"
        />
      </label>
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
          {saving ? "Saving..." : album ? "Save" : "Next: add photos"}
        </button>
        <Link
          href={album ? `/photos/${album.id}` : "/photos"}
          className="text-sm text-gray-500 underline"
        >
          Cancel
        </Link>
      </div>
    </form>
  );
}
