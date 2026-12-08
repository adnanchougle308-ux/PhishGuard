import { Suspense } from "react";
import { SignUp } from "@clerk/nextjs";

export default function SignUpPage() {
  return <main className="flex min-h-screen items-center justify-center bg-paper p-6"><Suspense fallback={<p>Loading sign up…</p>}><SignUp /></Suspense></main>;
}
