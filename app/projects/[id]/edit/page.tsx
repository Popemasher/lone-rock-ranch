import { notFound, redirect } from "next/navigation";
import { requireMember } from "@/lib/auth";
import type { Project } from "@/lib/projects";
import ProjectForm from "@/components/ProjectForm";
import { deleteProject } from "../../actions";

export default async function EditProjectPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const { supabase, userId, isAdmin } = await requireMember();

  const { data: project } = await supabase
    .from("projects")
    .select("*")
    .eq("id", id)
    .maybeSingle<Project>();
  if (!project) notFound();
  if (!isAdmin && project.created_by !== userId) redirect("/projects");

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Edit project</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <ProjectForm project={project} />
      </div>
      <details className="mt-6 text-sm">
        <summary className="cursor-pointer text-red-600">Delete this project</summary>
        <form action={deleteProject.bind(null, project.id)} className="mt-3">
          <p className="mb-3 break-words">
            This permanently removes “{project.title}” from the page. To keep a record
            of finished work, move it to Completed instead.
          </p>
          <button className="rounded-md bg-red-500 px-3 py-1.5 font-semibold text-white hover:bg-red-600">
            Yes, delete
          </button>
        </form>
      </details>
    </div>
  );
}
