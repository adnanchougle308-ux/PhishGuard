"use client";

import Link from "next/link";
import { SignInButton, UserButton, useAuth } from "@clerk/nextjs";
import { useEffect, useState } from "react";

const apiBase = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");

export default function AuthNav() {
  const { getToken, isLoaded, isSignedIn, userId } = useAuth();
  const [profile, setProfile] = useState<{ userId: string; role: string } | null>(null);
  useEffect(() => {
    if (!isLoaded || !isSignedIn || !userId || !apiBase) return;
    let active = true;
    void (async () => {
      try {
        const token = await getToken();
        if (!token) return;
        const response = await fetch(`${apiBase}/api/profile`, { headers: { Authorization: `Bearer ${token}` } });
        if (response.ok) {
          const result = await response.json();
          if (active) setProfile({ userId, role: result.role });
        }
      } catch { /* Navigation remains available; backend still enforces every role. */ }
    })();
    return () => { active = false; };
  }, [getToken, isLoaded, isSignedIn, userId]);
  const role = profile && profile.userId === userId ? profile.role : "";

  return (
    <div className="flex items-center gap-3 text-sm">
      {isLoaded && !isSignedIn ? <SignInButton mode="modal"><button className="font-medium text-soft underline underline-offset-4 hover:text-ink">Sign in</button></SignInButton> : null}
      {isSignedIn ? <>
        <nav className="hidden items-center gap-4 text-soft md:flex" aria-label="Account">
          <Link href="/history" className="hover:text-ink">History</Link>
          <Link href="/feedback" className="hover:text-ink">Feedback</Link>
          {role === "Analyst" || role === "Admin" ? <><Link href="/campaigns" className="hover:text-ink">Campaigns</Link><Link href="/analyst" className="hover:text-ink">Analyst</Link></> : null}
          {role === "Admin" ? <Link href="/admin" className="hover:text-ink">Admin</Link> : null}
        </nav>
        <Link href="/profile" className="hidden text-soft hover:text-ink sm:inline">Profile</Link>
        <UserButton />
      </> : null}
    </div>
  );
}
