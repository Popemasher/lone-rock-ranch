import { redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { albumPhotos, countPhotos } from "@/lib/photos/photos";
import { loadAlbum } from "@/lib/photos/load";
import AlbumForm from "@/components/AlbumForm";
import { deleteAlbum } from "../../actions";

export default async function EditAlbumPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { supabase, userId, isAdmin } = await requireMember();
  const album = await loadAlbum(supabase, id);
  if (!isAdmin && album.created_by !== userId) redirect(`/photos/${id}`);

  const photos = await albumPhotos(supabase, id);
  const others = photos.some((photo) => photo.created_by !== userId);

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit album</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <AlbumForm album={album} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this album</summary>
        {others && !isAdmin ? (
          <p className="mt-3">
            Other people have photos in this album, so only an admin can delete it.
          </p>
        ) : (
          <form action={deleteAlbum.bind(null, id)} className="mt-3">
            <p className="mb-3">
              This permanently removes the album
              {photos.length > 0 && ` and its ${countPhotos(photos.length)}`} from the site
              {others && ", including photos other people added"}. Full-size originals move to
              the trash in the ranch&apos;s Google Drive, which empties after 30 days.
            </p>
            <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
              Yes, delete
            </button>
          </form>
        )}
      </details>
    </div>
  );
}
