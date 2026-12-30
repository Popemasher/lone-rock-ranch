import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { countPhotos, photoLinks, type AlbumSummary } from "@/lib/photos/photos";
import LogoutButton from "@/components/LogoutButton";

export default async function PhotosPage() {
  const { supabase, isAdmin } = await requireMember();

  const { data: albums, error } = await supabase
    .from("album_summaries")
    .select("*")
    .order("created_at", { ascending: false })
    .returns<AlbumSummary[]>();

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";
  const covers = await photoLinks(
    supabase,
    (albums ?? []).flatMap((album) => album.preview_ids.slice(0, 1)),
    "thumb"
  );

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Photos</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {!error && (
            <Link
              href="/photos/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              New album
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "The photos page isn't set up yet."
            : "The photos could not be loaded. Please try again later."}
          {notSetUp && isAdmin && " It still needs its one-time database step in Supabase."}
        </p>
      ) : !albums?.length ? (
        <p className="rounded-2xl bg-white p-6 text-sm text-gray-500 shadow">
          No albums yet. Start the first one, such as &ldquo;Summer 2026&rdquo; or
          &ldquo;Old family photos&rdquo;.
        </p>
      ) : (
        <ul className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4">
          {albums.map((album) => {
            const cover = covers[album.preview_ids[0]];
            return (
              <li key={album.id}>
                <Link
                  href={`/photos/${album.id}`}
                  className="block overflow-hidden rounded-lg bg-white shadow transition hover:shadow-md"
                >
                  {cover ? (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img
                      src={cover}
                      alt=""
                      loading="lazy"
                      className="aspect-[4/3] w-full bg-gray-100 object-cover"
                    />
                  ) : (
                    <span className="flex aspect-[4/3] items-center justify-center bg-gray-100 text-xs text-gray-500">
                      No photos yet
                    </span>
                  )}
                  <span className="block px-3 py-2">
                    <span className="block break-words text-sm font-semibold text-ranch-green">
                      {album.title}
                    </span>
                    <span className="text-xs text-gray-500">{countPhotos(album.photo_count)}</span>
                  </span>
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
