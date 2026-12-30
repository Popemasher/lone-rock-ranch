import { notFound, redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import { isId, photoLinks, type Photo } from "@/lib/photos/photos";
import { driveConnected } from "@/lib/photos/drive";
import PhotoForm from "@/components/PhotoForm";
import OriginalPicker from "@/components/OriginalPicker";
import { deletePhoto } from "../../actions";

export default async function EditPhotoPage({
  params,
}: {
  params: Promise<{ id: string; photoId: string }>;
}) {
  const { id, photoId } = await params;
  const { supabase, userId, isAdmin } = await requireMember();
  if (!isId(id) || !isId(photoId)) notFound();

  const { data: photo } = await supabase
    .from("photos")
    .select("*")
    .eq("id", photoId)
    .eq("album_id", id)
    .maybeSingle<Photo>();
  if (!photo) notFound();
  if (!isAdmin && photo.created_by !== userId) redirect(`/photos/${id}`);
  const links = await photoLinks(supabase, [photoId], "thumb");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit photo</h1>
      <div className="flex flex-col gap-4 rounded-2xl bg-white p-6 shadow">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={links[photoId]} alt="" className="max-h-60 self-center rounded" />
        <PhotoForm photo={photo} />
        <div className="border-t border-gray-200 pt-3 text-sm text-gray-500">
          {photo.original_saved ? (
            "The full-size original is in the ranch's Google Drive."
          ) : driveConnected() && photo.created_by === userId ? (
            <OriginalPicker photoId={photoId} />
          ) : (
            "The full-size original isn't in the ranch's Google Drive."
          )}
        </div>
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this photo</summary>
        <form action={deletePhoto.bind(null, photoId)} className="mt-3">
          <p className="mb-3">
            This permanently removes the photo from the site.
            {photo.original_saved &&
              " The full-size original moves to the trash in the ranch's Google Drive, which empties after 30 days."}
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
