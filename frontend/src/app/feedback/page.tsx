"use client";

import Link from "next/link";
import { SignInButton, useAuth } from "@clerk/nextjs";
import { FormEvent, useState } from "react";

const apiBase = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");

export default function FeedbackPage() {
  const { getToken, isLoaded, isSignedIn } = useAuth();
  const [message, setMessage] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setStatus("");
    try {
      if (!apiBase) throw new Error("The API is not configured for this deployment.");
      const token = await getToken();
      const response = await fetch(`${apiBase}/api/feedback`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ message, report_type: "feedback" }) });
      const body = await response.json().catch(() => null);
      if (!response.ok) throw new Error(body?.detail || `Request failed (${response.status}).`);
      setMessage(""); setStatus("Feedback saved.");
    } catch (error) { setStatus(error instanceof Error ? error.message : "Could not save feedback."); }
    finally { setBusy(false); }
  }
  return <main className="mx-auto min-h-screen max-w-3xl px-5 py-10 sm:px-8"><Link href="/" className="text-sm text-soft underline underline-offset-4">← PhishGuard India</Link><h1 className="mt-8 font-display text-4xl font-bold">Feedback and reports</h1><p className="mt-3 text-soft">Your message is stored with your account and is visible to authorized operators.</p>{!isLoaded ? <p className="mt-6">Loading session…</p> : !isSignedIn ? <div className="mt-6"><SignInButton mode="modal"><button className="rounded-full bg-ink px-5 py-2 text-paper">Sign in to continue</button></SignInButton></div> : <form onSubmit={submit} className="mt-6 space-y-4"><label htmlFor="feedback" className="block text-sm">Message</label><textarea id="feedback" value={message} maxLength={5000} required onChange={(event) => setMessage(event.target.value)} className="min-h-40 w-full rounded-md border border-rule bg-panel p-4" /><button disabled={busy || !message.trim()} className="rounded-full bg-ink px-6 py-3 font-medium text-paper disabled:opacity-50">{busy ? "Saving…" : "Send feedback"}</button>{status ? <p role="status" className="text-sm text-soft">{status}</p> : null}</form>}</main>;
}
