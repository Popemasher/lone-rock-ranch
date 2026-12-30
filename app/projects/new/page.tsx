import { requireMember } from "@/lib/auth";
import ProjectForm from "@/components/ProjectForm";

export default async function NewProjectPage() {
  await requireMember();

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <h1 className="mb-6 text-2xl font-bold text-ranch-green">Add a project</h1>
      <div className="rounded-2xl bg-white p-6 shadow">
        <ProjectForm />
      </div>
    </div>
  );
}
