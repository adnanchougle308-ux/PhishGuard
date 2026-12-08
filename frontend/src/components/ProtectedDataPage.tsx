"use client";

import Link from "next/link";
import { SignInButton, useAuth } from "@clerk/nextjs";
import { useEffect, useState } from "react";

const apiBase = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");

export default function ProtectedDataPage({ title, endpoint }: { title: string; endpoint: string }) {
  const { getToken, isLoaded, isSignedIn, userId } = useAuth();
  const [loadedData, setLoadedData] = useState<{ userId: string; value: unknown } | null>(null);
  const [loadError, setLoadError] = useState<{ userId: string; message: string } | null>(null);
  useEffect(() => {
    if (!isLoaded || !isSignedIn || !userId) return;
    let active = true;
    void (async () => {
      try {
        if (!apiBase) throw new Error("The API is not configured for this deployment.");
        const token = await getToken();
        const response = await fetch(`${apiBase}${endpoint}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
        const body = await response.json().catch(() => null);
        if (!response.ok) throw new Error(body?.detail || `Request failed (${response.status}).`);
        if (active) setLoadedData({ userId, value: body });
      } catch (caught) {
        if (active) setLoadError({ userId, message: caught instanceof Error ? caught.message : "Could not load this page." });
      }
    })();
    return () => { active = false; };
  }, [endpoint, getToken, isLoaded, isSignedIn, userId]);

  const data = loadedData && loadedData.userId === userId ? loadedData.value : null;
  const error = loadError && loadError.userId === userId ? loadError.message : "";
  const loading = !isLoaded || (isSignedIn && loadedData?.userId !== userId && loadError?.userId !== userId);

  return (
    <main className="mx-auto min-h-screen max-w-5xl px-5 py-10 sm:px-8">
      <Link href="/" className="text-sm text-soft underline underline-offset-4">← PhishGuard India</Link>
      <h1 className="mt-8 font-display text-4xl font-bold tracking-tight">{title}</h1>
      {loading ? <p className="mt-6 text-soft">Loading…</p> : null}
      {!loading && !isSignedIn ? <div className="mt-6 rounded-lg border border-rule bg-panel p-6"><p>Sign in to access your protected records.</p><SignInButton mode="modal"><button className="mt-4 rounded-full bg-ink px-5 py-2 text-paper">Sign in</button></SignInButton></div> : null}
      {error ? <p role="alert" className="mt-6 border-l-2 border-signal pl-4 text-soft">{error}</p> : null}
      {data !== null ? <pre className="mt-6 overflow-auto rounded-lg border border-rule bg-panel p-5 text-sm leading-6 text-soft">{JSON.stringify(data, null, 2)}</pre> : null}
      {!loading && isSignedIn && !error && data === null ? <p className="mt-6 text-soft">No records are available yet.</p> : null}
    </main>
  );
}
