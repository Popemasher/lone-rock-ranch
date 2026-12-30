import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { formatDay } from "@/lib/calendar/dates";
import { GROUPS, type Project } from "@/lib/projects";
import LogoutButton from "@/components/LogoutButton";
import MoveMenu from "@/components/MoveMenu";

export default async function ProjectsPage() {
  const { supabase, userId, isAdmin } = await requireMember();

  const { data: projects, error } = await supabase
    .from("projects")
    .select("*")
    .order("completed_on", { ascending: false, nullsFirst: false })
    .order("created_at", { ascending: false })
    .returns<Project[]>();

  // PGRST205: the database doesn't have the table yet.
  const notSetUp = error?.code === "PGRST205";

  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">Ranch Projects</h1>
          <Link href="/dashboard" className="text-sm text-gray-500 underline">
            Back to dashboard
          </Link>
        </div>
        <div className="flex items-center gap-4">
          {!error && (
            <Link
              href="/projects/new"
              className="rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800"
            >
              Add a project
            </Link>
          )}
          <LogoutButton />
        </div>
      </div>

      {error ? (
        <p role="alert" className="rounded-2xl bg-white p-6 text-sm text-red-600 shadow">
          {notSetUp
            ? "The projects page isn't set up yet."
            : "The projects could not be loaded. Please try again later."}
          {notSetUp && isAdmin && " It still needs its one-time database step in Supabase."}
        </p>
      ) : (
        <div className="flex flex-col gap-4">
          {GROUPS.map((group) => {
            const inGroup = (projects ?? []).filter((p) => p.status === group.key);
            return (
              <section key={group.key}>
                <h2 className="mb-1 font-bold text-ranch-brown">
                  {group.name}{" "}
                  <span className="text-sm font-normal text-gray-500">{inGroup.length}</span>
                </h2>
                <ul className="divide-y divide-gray-200 rounded-lg bg-white shadow">
                  {!inGroup.length && (
                    <li className="px-3 py-1.5 text-sm text-gray-500">Nothing here yet.</li>
                  )}
                  {inGroup.map((project) => (
                    <li
                      key={project.id}
                      className="flex flex-wrap items-baseline justify-end gap-x-4 gap-y-1 px-3 py-1.5 text-sm"
                    >
                      <div className="min-w-0 flex-[1_1_16rem]">
                        <h3 className="inline break-words font-semibold text-ranch-green">
                          {project.title}
                        </h3>
                        {project.timing && (
                          <span className="ml-2 break-words text-ranch-brown">
                            {project.timing}
                          </span>
                        )}
                        <span className="ml-2 text-xs text-gray-500">
                          {project.author_name || "A family member"}
                          {project.completed_on &&
                            `, completed ${formatDay(project.completed_on, {
                              month: "short",
                              day: "numeric",
                              year: "numeric",
                            })}`}
                        </span>
                        <ProjectDetails text={project.details} />
                      </div>
                      {(isAdmin || project.created_by === userId) && (
                        <div className="flex items-center gap-3 text-xs text-gray-500">
                          <MoveMenu project={project} />
                          <Link
                            href={`/projects/${project.id}/edit`}
                            aria-label={`Edit ${project.title}`}
                            className="underline"
                          >
                            Edit
                          </Link>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}

// Long details take one line until they are opened.
function ProjectDetails({ text }: { text: string }) {
  if (!text) return null;
  if (text.length <= 100 && !text.includes("\n"))
    return <p className="break-words text-gray-600">{text}</p>;

  return (
    <details className="group text-gray-600">
      <summary className="flex cursor-pointer list-none gap-2 [&::-webkit-details-marker]:hidden">
        <span className="truncate group-open:hidden">{text}</span>
        <span className="shrink-0 underline group-open:hidden">More</span>
        <span className="hidden underline group-open:inline">Less</span>
      </summary>
      <p className="whitespace-pre-line break-words">{text}</p>
    </details>
  );
}
