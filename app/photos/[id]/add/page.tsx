import { requireMember } from "@/lib/auth";
import { loadAlbum } from "@/lib/photos/load";
import { driveConnected } from "@/lib/photos/drive";
import PhotoUploader from "@/components/PhotoUploader";

export default async function AddPhotosPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { supabase } = await requireMember();
  const album = await loadAlbum(supabase, id);

  return (
    <div className="mx-auto max-w-2xl px-4 py-6">
      <h1 className="mb-4 break-words text-2xl font-bold text-ranch-green">
        Add photos to {album.title}
      </h1>
      <PhotoUploader albumId={id} keepOriginals={driveConnected()} />
    </div>
  );
}
