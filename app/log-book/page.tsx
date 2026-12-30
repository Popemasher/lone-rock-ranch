import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { visitDates, type Visit } from "@/lib/visits";
import { countPhotos, photoLinks, type AlbumSummary } from "@/lib/photos/photos";
import { addVisitPhotos } from "@/app/photos/actions";
import LogoutButton from "@/components/LogoutButton";

export default async function LogBookPage() {
  const { supabase, userId, isAdmin } = await requireMember();

  const { data: visits, error } = await supabase
    .from("visits")
    .select("*")
    .order("first_day", { ascending: false })
    .order("created_at", { ascending: false })
    .returns<Visit[]>();

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";

  // Until the photos have had their one-time database step, the log book works
  // without them.
  const { data: albums } = visits?.length
    ? await supabase
        .from("album_summaries")
        .select("*")
        .not("visit_id", "is", null)
        .returns<AlbumSummary[]>()
    : { data: null };
  const albumOf = new Map(albums?.map((album) => [album.visit_id, album]));
  const thumbs = await photoLinks(
    supabase,
    (albums ?? []).flatMap((album) => album.preview_ids),
    "thumb"
  );

  const years: { year: string; visits: Visit[] }[] = [];
  for (const visit of visits ?? []) {
    const year = visit.first_day.slice(0, 4);
    if (years.at(-1)?.year !== year) years.push({ year, visits: [] });
    years.at(-1)!.visits.push(visit);
  }

  return (
    <div className="mx-auto max-w-3xl px-4 py-10">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">
            Family Register / Log Book
          </h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {!error && (
            <Link
              href="/log-book/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              Add a visit
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "The log book isn't set up yet."
            : "The log book could not be loaded. Please try again later."}
          {notSetUp && isAdmin && " It still needs its one-time database step in Supabase."}
        </p>
      ) : !visits?.length ? (
        <p className="rounded-2xl bg-white p-6 text-sm text-gray-500 shadow">
          No visits yet. Be the first to sign the log book: add who came, when, and
          what you did.
        </p>
      ) : (
        years.map(({ year, visits }) => (
          <section key={year} className="mb-8">
            <h2 className="mb-3 flex items-baseline gap-3 text-xl font-bold text-ranch-brown">
              {year}
              <span className="text-sm font-normal text-gray-500">
                {visits.length} {visits.length === 1 ? "visit" : "visits"}
              </span>
            </h2>
            <div className="flex flex-col gap-4">
              {visits.map((visit) => (
                <article key={visit.id} className="rounded-2xl bg-white p-5 shadow">
                  <h3 className="font-semibold text-ranch-green">{visitDates(visit)}</h3>
                  <p className="mt-1 whitespace-pre-line break-words text-sm font-medium text-ranch-brown">
                    {visit.visitors}
                  </p>
                  <p className="mt-3 whitespace-pre-line break-words">{visit.story}</p>
                  <VisitPhotos album={albumOf.get(visit.id)} thumbs={thumbs} />
                  <div className="mt-4 flex items-center justify-between gap-4 text-xs text-gray-500">
                    <span>Written by {visit.author_name || "a family member"}</span>
                    <div className="flex shrink-0 gap-4">
                      {albums && (
                        <form action={addVisitPhotos.bind(null, visit.id)}>
                          <button className="underline">Add photos</button>
                        </form>
                      )}
                      {(isAdmin || visit.created_by === userId) && (
                        <Link href={`/log-book/${visit.id}/edit`} className="underline">
                          Edit
                        </Link>
                      )}
                    </div>
                  </div>
                </article>
              ))}
            </div>
          </section>
        ))
      )}
    </div>
  );
}

function VisitPhotos({
  album,
  thumbs,
}: {
  album: AlbumSummary | undefined;
  thumbs: Record<string, string>;
}) {
  if (!album?.photo_count) return null;

  return (
    <Link href={`/photos/${album.id}`} className="mt-3 block text-sm text-gray-500">
      <span className="grid grid-cols-4 gap-1">
        {album.preview_ids.map((id) => (
          // eslint-disable-next-line @next/next/no-img-element
          <img
            key={id}
            src={thumbs[id]}
            alt=""
            loading="lazy"
            className="aspect-square w-full rounded bg-gray-100 object-cover"
          />
        ))}
      </span>
      <span className="mt-1 block underline">See {countPhotos(album.photo_count)}</span>
    </Link>
  );
}
