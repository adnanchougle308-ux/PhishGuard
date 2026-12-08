import { Suspense } from "react";
import { SignIn } from "@clerk/nextjs";

export default function SignInPage() {
  return <main className="flex min-h-screen items-center justify-center bg-paper p-6"><Suspense fallback={<p>Loading sign in…</p>}><SignIn /></Suspense></main>;
}
