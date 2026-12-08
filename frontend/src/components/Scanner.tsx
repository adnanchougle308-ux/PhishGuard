"use client";

import { SignInButton, useAuth } from "@clerk/nextjs";
import { useState } from "react";

type Mode = "message" | "email" | "qr" | "link";
type Verdict = "Phishing" | "Suspicious" | "Safe" | "Cannot Determine";
type Result = {
  submission_id: string;
  type: "URL" | "SMS" | "EMAIL" | "QR";
  created_at: string;
  verdict: Verdict;
  evidence: Record<string, unknown>;
  explanation: string[];
  reliability: {
    abstained: boolean;
    confidence: number | null;
    model_message?: string;
    limitations?: string[];
  };
  next_steps?: string[];
  campaign_id?: string | null;
};

const modes: { id: Mode; label: string; hint: string }[] = [
  { id: "message", label: "Message", hint: "Paste the text of an SMS or chat message" },
  { id: "email", label: "Email", hint: "Upload the email as a .eml file" },
  { id: "qr", label: "QR code", hint: "Upload a PNG, JPEG or WebP image of the QR code" },
  { id: "link", label: "Link", hint: "Paste the link exactly as you received it" },
];

const tone: Record<Verdict, string> = {
  Phishing: "border-signal text-signal",
  Suspicious: "border-amber text-amber",
  Safe: "border-ok text-ok",
  "Cannot Determine": "border-soft text-soft",
};

const apiBase = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");

export default function Scanner() {
  const { getToken, isLoaded, isSignedIn } = useAuth();
  const [mode, setMode] = useState<Mode>("message");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [status, setStatus] = useState<"idle" | "loading" | "error">("idle");
  const [error, setError] = useState("");
  const [result, setResult] = useState<Result | null>(null);

  const needsFile = mode === "email" || mode === "qr";
  const ready = needsFile ? file !== null : text.trim().length > 0;
  const current = modes.find((item) => item.id === mode)!;

  function pick(next: Mode) {
    setMode(next);
    setText("");
    setFile(null);
    setResult(null);
    setError("");
    setStatus("idle");
  }

  async function check(e: React.FormEvent) {
    e.preventDefault();
    if (!ready || !isLoaded || !isSignedIn) return;
    setStatus("loading");
    setResult(null);
    setError("");
    try {
      if (!apiBase) throw new Error("The analysis API is not configured for this deployment.");
      const token = await getToken();
      if (!token) throw new Error("Your Clerk session could not be verified. Sign in again.");
      const isText = mode === "message" || mode === "link";
      const endpoint = mode === "message" ? "sms" : mode === "link" ? "url" : mode;
      const body = isText ? JSON.stringify(mode === "link" ? { url: text } : { text }) : (() => {
        const form = new FormData();
        if (file) form.append("file", file);
        return form;
      })();
      const response = await fetch(`${apiBase}/api/analyze/${endpoint}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, ...(isText ? { "Content-Type": "application/json" } : {}) },
        body,
      });
      const payload = await response.json().catch(() => null) as (Result & { detail?: string }) | null;
      if (!response.ok) throw new Error(payload?.detail || `Analysis request failed (${response.status}).`);
      setResult(payload as Result);
      setStatus("idle");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "The analysis request failed. Try again.");
      setStatus("error");
    }
  }

  return (
    <form onSubmit={check} className="rounded-lg border border-rule bg-panel p-5 sm:p-7" id="check">
      <h2 className="font-display text-2xl font-semibold tracking-tight">What did you receive?</h2>

      <div className="mt-5 flex flex-wrap gap-2" role="group" aria-label="Type of item">
        {modes.map((item) => (
          <button key={item.id} type="button" aria-pressed={mode === item.id} onClick={() => pick(item.id)}
            className={`rounded-full border px-4 py-2 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink ${mode === item.id ? "border-ink bg-ink text-paper" : "border-rule text-soft hover:border-ink hover:text-ink"}`}>
            {item.label}
          </button>
        ))}
      </div>

      <label htmlFor="item" className="mt-6 block text-sm text-soft">{current.hint}</label>
      {needsFile ? (
        <input id="item" type="file" accept={mode === "email" ? ".eml,message/rfc822" : ".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"}
          onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          className="mt-2 block w-full rounded-md border border-dashed border-rule bg-paper p-4 text-sm file:mr-4 file:rounded file:border-0 file:bg-ink file:px-3 file:py-1.5 file:text-sm file:font-medium file:text-paper" />
      ) : (
        <textarea id="item" rows={mode === "link" ? 2 : 5} value={text} onChange={(event) => setText(event.target.value)}
          placeholder={mode === "link" ? "https://" : "Dear customer, your account will be blocked…"}
          className="mt-2 w-full resize-none rounded-md border border-rule bg-paper p-3.5 text-[15px] leading-6 placeholder:text-dim focus:border-ink focus:outline-none" />
      )}

      <p className="mt-2 text-xs text-soft">Leave out OTPs, passwords and card numbers. Submitted items are stored in private analysis history.</p>
      <div className="mt-5 flex flex-wrap items-center gap-4">
        {isSignedIn ? (
          <button type="submit" disabled={!ready || status === "loading" || !isLoaded}
            className="rounded-full bg-ink px-7 py-3 font-medium text-paper hover:bg-ink/90 disabled:cursor-not-allowed disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink">
            {status === "loading" ? "Checking…" : "Check this"}
          </button>
        ) : (
          <SignInButton mode="modal"><button type="button" className="rounded-full bg-ink px-7 py-3 font-medium text-paper">Sign in to check and save</button></SignInButton>
        )}
        {!isLoaded && <span className="text-sm text-soft">Loading your session…</span>}
      </div>

      <div aria-live="polite">
        {status === "error" && <p className="mt-6 border-l-[3px] border-signal pl-4 text-sm leading-6">{error}</p>}
        {result && (
          <section className="mt-7 border-t border-rule pt-6">
            <p className="text-sm text-soft">Saved result · {result.type} · {new Date(result.created_at).toLocaleString()}</p>
            <p className={`mt-1 inline-block border-b-[3px] font-display text-4xl font-bold tracking-tight ${tone[result.verdict]}`}>{result.verdict}</p>
            <h3 className="mt-6 font-display text-lg font-semibold">Why</h3>
            <ul className="mt-2 list-disc space-y-2 pl-5 text-[15px] leading-6">{result.explanation.map((reason, index) => <li key={`${index}-${reason}`}>{reason}</li>)}</ul>
            <h3 className="mt-6 font-display text-lg font-semibold">Evidence collected</h3>
            <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md bg-paper p-3 text-xs leading-5 text-soft">{JSON.stringify(result.evidence, null, 2)}</pre>
            {result.reliability.limitations?.length ? <><h3 className="mt-6 font-display text-lg font-semibold">What we couldn’t verify</h3><ul className="mt-2 list-disc space-y-2 pl-5 text-sm leading-6 text-soft">{result.reliability.limitations.map((item) => <li key={item}>{item}</li>)}</ul></> : null}
            <p className="mt-4 text-xs text-soft">{result.reliability.model_message || "ML model inference is currently unavailable"}; no confidence score is available.</p>
            {result.next_steps?.length ? <><h3 className="mt-6 font-display text-lg font-semibold">What to do</h3><ul className="mt-2 list-disc space-y-2 pl-5 text-[15px] leading-6">{result.next_steps.map((step) => <li key={step}>{step}</li>)}</ul></> : null}
            <p className="mt-5 text-xs text-soft">Saved submission: {result.submission_id}</p>
          </section>
        )}
      </div>
    </form>
  );
}
