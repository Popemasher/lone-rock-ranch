import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { formatDay, toLocal } from "@/lib/calendar/dates";
import { linkParts, SECTIONS, type RanchInfo, type Section } from "@/lib/ranch-info";
import LogoutButton from "@/components/LogoutButton";

export default async function RanchInfoPage() {
  const { supabase, isAdmin } = await requireMember();

  const { data, error } = await supabase
    .from("ranch_info")
    .select("key, body, updated_at")
    .returns<RanchInfo[]>();

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";

  const rows = new Map((data ?? []).map((row) => [row.key, row]));
  // Members see only what has been filled in. Admins also see what is missing.
  const shown = SECTIONS.filter((section) => isAdmin || rows.get(section.key)?.body);
  const urgent = shown.filter((section) => section.urgent);
  const everyday = shown.filter((section) => !section.urgent);

  const card = (section: Section) => (
    <InfoCard key={section.key} section={section} info={rows.get(section.key)} isAdmin={isAdmin} />
  );

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Ranch Info and Emergencies</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <LogoutButton />
      </div>

      {error && (
        <p role="alert" className="mb-4 rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "The ranch info page isn't set up yet."
            : "The ranch info could not be loaded. Please try again later."}
          {notSetUp && isAdmin && " It still needs its one-time database step in Supabase."}
        </p>
      )}

      <section>
        <h2 className="mb-2 font-bold text-red-700">In an emergency</h2>
        <a
          href="tel:911"
          className="mb-3 block rounded-lg bg-red-700 px-4 py-3 text-center text-lg font-bold text-white hover:bg-red-800"
        >
          Call 911
        </a>
        {!error && <div className="grid gap-3 md:grid-cols-2">{urgent.map(card)}</div>}
      </section>

      {!error && everyday.length > 0 && (
        <section className="mt-6">
          <h2 className="mb-2 font-bold text-ranch-brown">Staying at the ranch</h2>
          <div className="grid gap-3 md:grid-cols-2">{everyday.map(card)}</div>
        </section>
      )}

      {!error && !shown.length && (
        <p className="rounded-lg bg-white p-4 text-sm text-gray-500 shadow">
          The ranch&apos;s details haven&apos;t been added yet.
        </p>
      )}
    </div>
  );
}

function InfoCard({
  section,
  info,
  isAdmin,
}: {
  section: Section;
  info?: RanchInfo;
  isAdmin: boolean;
}) {
  return (
    <section className="min-w-0 rounded-lg bg-white p-4 shadow">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="font-semibold text-ranch-green">{section.name}</h3>
        {isAdmin && (
          <Link
            href={`/ranch-info/${section.key}/edit`}
            aria-label={`${info?.body ? "Edit" : "Add"} ${section.name}`}
            className="text-xs text-gray-500 underline"
          >
            {info?.body ? "Edit" : "Add"}
          </Link>
        )}
      </div>
      {info?.body ? (
        <>
          <p className="mt-1 whitespace-pre-line break-words text-sm text-gray-700">
            {linkParts(info.body).map((part, i) =>
              part.href ? (
                <a
                  key={i}
                  href={part.href}
                  {...(part.href.startsWith("tel:")
                    ? {}
                    : { target: "_blank", rel: "noopener noreferrer" })}
                  className="font-semibold text-ranch-green underline"
                >
                  {part.map ? "Open the map" : part.text}
                </a>
              ) : (
                part.text
              )
            )}
          </p>
          <p className="mt-2 text-xs text-gray-500">
            Updated{" "}
            {formatDay(toLocal(new Date(info.updated_at)).day, {
              month: "short",
              day: "numeric",
              year: "numeric",
            })}
          </p>
        </>
      ) : (
        <p className="mt-1 text-sm text-gray-500">
          Not filled in yet, so members don&apos;t see this. {section.hint}.
        </p>
      )}
    </section>
  );
}
