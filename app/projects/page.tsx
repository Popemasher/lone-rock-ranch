import Link from "next/link";
import { requireMember } from "@/lib/auth";
import { formatDay } from "@/lib/calendar/dates";
import { GROUPS, type Project } from "@/lib/projects";
import LogoutButton from "@/components/LogoutButton";
import MoveButton from "@/components/MoveButton";
import { moveProject } from "./actions";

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
    <div className="mx-auto max-w-5xl px-4 py-10">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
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
        <div className="grid grid-cols-1 gap-x-6 gap-y-8 md:grid-cols-2">
          {GROUPS.map((group) => {
            const inGroup = (projects ?? []).filter((p) => p.status === group.key);
            return (
              <section key={group.key} className="min-w-0">
                <h2 className="text-xl font-bold text-ranch-brown">
                  {group.name}{" "}
                  <span className="text-sm font-normal text-gray-500">{inGroup.length}</span>
                </h2>
                <p className="mb-3 text-sm text-gray-500">{group.hint}</p>
                <div className="flex flex-col gap-4">
                  {!inGroup.length && (
                    <p className="rounded-2xl border border-dashed border-gray-300 p-5 text-sm text-gray-500">
                      Nothing here yet.
                    </p>
                  )}
                  {inGroup.map((project) => (
                    <article key={project.id} className="rounded-2xl bg-white p-5 shadow">
                      <h3 className="break-words font-semibold text-ranch-green">
                        {project.title}
                      </h3>
                      {project.timing && (
                        <p className="mt-1 break-words text-sm font-medium text-ranch-brown">
                          {project.timing}
                        </p>
                      )}
                      {project.details && (
                        <p className="mt-2 whitespace-pre-line break-words text-sm">
                          {project.details}
                        </p>
                      )}
                      <p className="mt-3 text-xs text-gray-500">
                        Posted by {project.author_name || "a family member"}
                        {project.completed_on &&
                          `. Completed ${formatDay(project.completed_on, {
                            month: "long",
                            day: "numeric",
                            year: "numeric",
                          })}`}
                      </p>
                      {(isAdmin || project.created_by === userId) && (
                        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-gray-100 pt-3 text-xs text-gray-500">
                          <span>Move to:</span>
                          {GROUPS.filter((g) => g.key !== project.status).map((g) => (
                            <form key={g.key} action={moveProject.bind(null, project.id, g.key)}>
                              <MoveButton
                                label={g.key === "maintenance" ? "Maintenance" : g.name}
                                title={project.title}
                              />
                            </form>
                          ))}
                          <Link
                            href={`/projects/${project.id}/edit`}
                            aria-label={`Edit ${project.title}`}
                            className="ml-auto py-1 underline"
                          >
                            Edit
                          </Link>
                        </div>
                      )}
                    </article>
                  ))}
                </div>
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
