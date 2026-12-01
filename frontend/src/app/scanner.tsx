"use client";

import { useState } from "react";

type Mode = "message" | "email" | "qr" | "link";
type Verdict = "Phishing" | "Suspicious" | "Safe" | "Cannot determine";
type Result = {
  verdict: Verdict;
  reasons: string[];
  unverified?: string[];
  nextSteps: string[];
  campaign?: string;
};

const modes: { id: Mode; label: string; hint: string }[] = [
  { id: "message", label: "Message", hint: "Paste the text of an SMS or chat message" },
  { id: "email", label: "Email", hint: "Upload the email as a .eml file" },
  { id: "qr", label: "QR code", hint: "Upload a photo or screenshot of the QR code" },
  { id: "link", label: "Link", hint: "Paste the link exactly as you received it" },
];

const tone: Record<Verdict, string> = {
  Phishing: "border-signal text-signal",
  Suspicious: "border-amber text-amber",
  Safe: "border-ok text-ok",
  "Cannot determine": "border-soft text-soft",
};

// Shown by "See a sample result" so the page can be demoed before the API is connected.
const sample: Result = {
  verdict: "Phishing",
  reasons: [
    "The message says it is from SBI, but the link goes to sbi-kyc-verify.xyz, which is not an SBI address.",
    "That domain was registered 3 days ago.",
    "It was sent from an ordinary mobile number, not a bank sender ID.",
  ],
  unverified: ["The login page could not be opened safely, so its content was not checked."],
  nextSteps: [
    "Don’t tap the link or reply.",
    "Report it at cybercrime.gov.in.",
    "If you already entered details, call your bank and the 1930 helpline now.",
  ],
  campaign: "Matches 14 earlier reports of the same “SBI KYC” message.",
};

export default function Scanner() {
  const [mode, setMode] = useState<Mode>("message");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [status, setStatus] = useState<"idle" | "loading" | "error">("idle");
  const [result, setResult] = useState<Result | null>(null);
  const [isSample, setIsSample] = useState(false);

  const needsFile = mode === "email" || mode === "qr";
  const ready = needsFile ? file !== null : text.trim().length > 0;
  const current = modes.find((m) => m.id === mode)!;

  function pick(next: Mode) {
    setMode(next);
    setText("");
    setFile(null);
    setResult(null);
    setStatus("idle");
  }

  async function check(e: React.FormEvent) {
    e.preventDefault();
    if (!ready) return;
    setStatus("loading");
    setResult(null);
    setIsSample(false);
    const body = new FormData();
    body.append("mode", mode);
    if (needsFile && file) body.append("file", file);
    else body.append("text", text);
    try {
      const res = await fetch("/api/analyze", { method: "POST", body });
      if (!res.ok) throw new Error(String(res.status));
      setResult((await res.json()) as Result);
      setStatus("idle");
    } catch {
      setStatus("error");
    }
  }

  return (
    <form
      onSubmit={check}
      className="rounded-lg border border-rule bg-panel p-5 sm:p-7"
      id="check"
    >
      <h2 className="font-display text-2xl font-semibold tracking-tight">
        What did you receive?
      </h2>

      <div className="mt-5 flex flex-wrap gap-2" role="group" aria-label="Type of item">
        {modes.map((m) => (
          <button
            key={m.id}
            type="button"
            aria-pressed={mode === m.id}
            onClick={() => pick(m.id)}
            className={`rounded-full border px-4 py-2 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink ${
              mode === m.id
                ? "border-ink bg-ink text-paper"
                : "border-rule text-soft hover:border-ink hover:text-ink"
            }`}
          >
            {m.label}
          </button>
        ))}
      </div>

      <label htmlFor="item" className="mt-6 block text-sm text-soft">
        {current.hint}
      </label>

      {needsFile ? (
        <input
          id="item"
          type="file"
          accept={mode === "email" ? ".eml,message/rfc822" : "image/*"}
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="mt-2 block w-full rounded-md border border-dashed border-rule bg-paper p-4 text-sm file:mr-4 file:rounded file:border-0 file:bg-ink file:px-3 file:py-1.5 file:text-sm file:font-medium file:text-paper"
        />
      ) : (
        <textarea
          id="item"
          rows={mode === "link" ? 2 : 5}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={
            mode === "link" ? "https://" : "Dear customer, your account will be blocked…"
          }
          className="mt-2 w-full resize-none rounded-md border border-rule bg-paper p-3.5 text-[15px] leading-6 placeholder:text-dim focus:border-ink focus:outline-none"
        />
      )}

      <p className="mt-2 text-xs text-soft">
        Leave out OTPs, passwords and card numbers.
      </p>

      <div className="mt-5 flex flex-wrap items-center gap-4">
        <button
          type="submit"
          disabled={!ready || status === "loading"}
          className="rounded-full bg-ink px-7 py-3 font-medium text-paper hover:bg-ink/90 disabled:cursor-not-allowed disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink"
        >
          {status === "loading" ? "Checking…" : "Check this"}
        </button>
        <button
          type="button"
          onClick={() => {
            setResult(sample);
            setIsSample(true);
            setStatus("idle");
          }}
          className="text-sm font-medium text-soft underline underline-offset-4 hover:text-ink"
        >
          See a sample result
        </button>
      </div>

      <div aria-live="polite">
        {status === "error" && (
          <p className="mt-6 border-l-[3px] border-signal pl-4 text-sm leading-6">
            We couldn’t reach the checker. Try again in a moment. If money is
            at risk, call 1930 now instead of waiting.
          </p>
        )}

        {result && (
          <section className="mt-7 border-t border-rule pt-6">
            <p className="text-sm text-soft">
              {isSample ? "Sample result" : "Result"}
            </p>
            <p
              className={`mt-1 inline-block border-b-[3px] font-display text-4xl font-bold tracking-tight ${tone[result.verdict]}`}
            >
              {result.verdict}
            </p>

            <h3 className="mt-6 font-display text-lg font-semibold">Why</h3>
            <ul className="mt-2 list-disc space-y-2 pl-5 text-[15px] leading-6">
              {result.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>

            {result.unverified && result.unverified.length > 0 && (
              <>
                <h3 className="mt-6 font-display text-lg font-semibold">
                  What we couldn’t check
                </h3>
                <ul className="mt-2 list-disc space-y-2 pl-5 text-[15px] leading-6 text-soft">
                  {result.unverified.map((u) => (
                    <li key={u}>{u}</li>
                  ))}
                </ul>
              </>
            )}

            <h3 className="mt-6 font-display text-lg font-semibold">What to do</h3>
            <ul className="mt-2 list-disc space-y-2 pl-5 text-[15px] leading-6">
              {result.nextSteps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>

            {result.campaign && (
              <p className="mt-6 rounded-md bg-paper p-3.5 text-sm leading-6">
                {result.campaign}
              </p>
            )}
          </section>
        )}
      </div>
    </form>
  );
}