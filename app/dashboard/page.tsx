import { redirect } from "next/navigation";
import { canViewFinances } from "@/lib/auth";
import { today, type Announcement } from "@/lib/announcements";
import { createClient } from "@/lib/supabase/server";
import Announcements from "@/components/Announcements";
import LogoutButton from "@/components/LogoutButton";
import PhotoBackground from "@/components/PhotoBackground";
import Link from "next/link";

const FEATURES = [
  {
    name: "Ranch Info and Emergencies",
    desc: "Who to call, directions, the gate, Wi-Fi, and opening and closing the house",
    href: "/ranch-info",
  },
  { name: "Family Directory", desc: "Phone numbers, emails and addresses", href: "/directory" },
  {
    name: "Finances",
    desc: "Account balances, the yearly budget, and your private page",
    href: "/finances",
  },
  { name: "Calendar", desc: "Ranch usage schedule", href: "/calendar" },
  { name: "Photos", desc: "Shared family photo albums", href: "/photos" },
  {
    name: "Ranch Projects",
    desc: "Ongoing, proposed and completed work, and maintenance reminders",
    href: "/projects",
  },
  { name: "Meeting Minutes", desc: "Records of family meetings", href: "/minutes" },
  {
    name: "Important Documents",
    desc: "The LLC agreement and other ranch papers",
    href: "/documents",
  },
  {
    name: "Family Register / Log Book",
    desc: "Who visited the ranch, when, and what they did",
    href: "/log-book",
  },
];

export default async function DashboardPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) redirect("/login");

  const { data: profile } = await supabase
    .from("profiles")
    .select("full_name, status, is_admin")
    .eq("id", user.id)
    .single();

  if (!profile || profile.status !== "approved") redirect("/pending");

  const [showFinances, { data: announcements, error }] = await Promise.all([
    canViewFinances({ supabase, userId: user.id, isAdmin: profile.is_admin }),
    supabase
      .from("announcements")
      .select("*")
      .or(`show_until.is.null,show_until.gte.${today()}`)
      .order("created_at", { ascending: false })
      .returns<Announcement[]>(),
  ]);
  // The rest of the dashboard works without announcements. PGRST205: the
  // database doesn't have the table yet.
  if (error && error.code !== "PGRST205") console.error(error);
  const features = FEATURES.filter((f) => showFinances || f.href !== "/finances");

  return (
    <div className="mx-auto max-w-4xl px-4 py-10">
      <PhotoBackground />
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-white p-5 shadow">
        <div>
          <h1 className="text-2xl font-bold text-ranch-green">
            Lone Rock Ranch
          </h1>
          <p className="text-sm text-gray-500">
            Welcome, {profile.full_name || user.email}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          {profile.is_admin && (
            <>
              <Link
                href="/announcements"
                className="text-sm font-semibold text-ranch-gold underline"
              >
                Announcements
              </Link>
              <Link
                href="/admin"
                className="text-sm font-semibold text-ranch-gold underline"
              >
                Member Approvals
              </Link>
            </>
          )}
          <LogoutButton />
        </div>
      </div>

      <Announcements announcements={announcements ?? []} />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 md:grid-cols-3">
        {features.map((f) => {
          const card = (
            <div className="h-full rounded-2xl bg-white p-5 shadow transition hover:shadow-md">
              <h2 className="font-semibold text-ranch-brown">{f.name}</h2>
              <p className="mt-1 text-sm text-gray-500">{f.desc}</p>
              <p className="mt-3 text-xs uppercase tracking-wide text-ranch-gold">
                {f.href === "#" ? "Coming soon" : "Open"}
              </p>
            </div>
          );
          return f.href === "#" ? (
            <div key={f.name}>{card}</div>
          ) : (
            <Link key={f.name} href={f.href}>
              {card}
            </Link>
          );
        })}
      </div>
    </div>
  );
}
