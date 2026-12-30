"use client";

import { useTransition } from "react";
import { moveProject } from "@/app/projects/actions";
import { GROUPS, type Group, type Project } from "@/lib/projects";

export default function MoveMenu({ project }: { project: Project }) {
  const [pending, startTransition] = useTransition();

  return (
    <select
      aria-label={`Move ${project.title} to another group`}
      value=""
      disabled={pending}
      onChange={(event) => {
        const group = event.target.value as Group;
        startTransition(() => moveProject(project.id, group));
      }}
      className="w-24 rounded-md border border-gray-300 bg-white px-1 py-0.5 text-xs text-ranch-brown disabled:opacity-60"
    >
      <option value="" disabled>
        {pending ? "Moving..." : "Move to..."}
      </option>
      {GROUPS.filter((group) => group.key !== project.status).map((group) => (
        <option key={group.key} value={group.key}>
          {group.name}
        </option>
      ))}
    </select>
  );
}
