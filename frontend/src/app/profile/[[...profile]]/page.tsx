import { Suspense } from "react";
import { UserProfile } from "@clerk/nextjs";

export default function ProfilePage() {
  return <main className="flex min-h-screen items-center justify-center bg-paper p-6"><Suspense fallback={<p>Loading profile…</p>}><UserProfile /></Suspense></main>;
}
