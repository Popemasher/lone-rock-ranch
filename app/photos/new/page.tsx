import { requireMember } from "@/lib/auth";
import AlbumForm from "@/components/AlbumForm";

export default async function NewAlbumPage() {
  await requireMember();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">New album</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <AlbumForm />
      </div>
    </div>
  );
}
