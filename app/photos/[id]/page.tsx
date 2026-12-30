import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { albumPhotos, countPhotos, photoLinks } from "@/lib/photos/photos";
import { loadAlbum } from "@/lib/photos/load";
import PhotoGrid from "@/components/PhotoGrid";
import LogoutButton from "@/components/LogoutButton";

export default async function AlbumPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { supabase, userId, isAdmin } = await requireMember();
  const album = await loadAlbum(supabase, id);
  const photos = await albumPhotos(supabase, id);
  const ids = photos.map((photo) => photo.id);
  const [thumbs, fulls] = await Promise.all([
    photoLinks(supabase, ids, "thumb"),
    photoLinks(supabase, ids, "full"),
  ]);

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="break-words text-2xl font-bold text-ranch-green">{album.title}</h1>
          <p className="flex flex-wrap gap-x-4 text-sm text-gray-500">
            <span>
              {countPhotos(photos.length)}, started by {album.author_name || "a family member"}
            </span>
            <Link href="/photos" className="underline">
              All albums
            </Link>
            {album.visit_id && (
              <Link href="/log-book" className="underline">
                Log book
              </Link>
            )}
            {(isAdmin || album.created_by === userId) && (
              <Link href={`/photos/${id}/edit`} className="underline">
                Edit album
              </Link>
            )}
          </p>
        </div>
        <div className="flex items-center gap-4">
          <Link
            href={`/photos/${id}/add`}
            className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
          >
            Add photos
          </Link>
          <LogoutButton />
        </div>
      </div>

      {photos.length ? (
        <PhotoGrid
          photos={photos.map((photo) => ({
            ...photo,
            thumb: thumbs[photo.id] ?? "",
            full: fulls[photo.id] ?? "",
            canEdit: isAdmin || photo.created_by === userId,
          }))}
        />
      ) : (
        <p className="rounded-2xl bg-white p-6 text-sm text-gray-500 shadow">
          No photos in this album yet. Anyone in the family can add some.
        </p>
      )}
    </div>
  );
}
