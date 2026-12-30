import { useCallback, useEffect, useLayoutEffect, useState } from "react";

interface Step {
  // The menu item the step is about; none for the first and last step.
  target?: string;
  title: string;
  text: string;
}

const STEPS: Step[] = [
  { title: "A short tour", text: "Where things are, in six steps. It takes under a minute." },
  {
    target: "overview",
    title: "Overview",
    text: "All your domains together: how much mail passes, what fails, and the action queue with what to fix first.",
  },
  {
    target: "domains",
    title: "Domains",
    text: "One page per domain: its grade, fixes, DNS checks, senders and reports. Protection (preview) shows the steps to a strict policy.",
  },
  { target: "team", title: "Team", text: "Invite colleagues and choose who is an admin." },
  { target: "settings", title: "Settings", text: "The report mailbox, how domains are rated, sign-in, and your own account." },
  { title: "That's it", text: "You can start this tour again with Tour, at the bottom of the menu." },
];

const key = (userId: string) => `yetanotherdmarctool-tour-seen-${userId}`;

export function tourSeen(userId: string): boolean {
  try {
    return localStorage.getItem(key(userId)) !== null;
  } catch {
    return true; // no storage: don't ask on every page
  }
}

function markSeen(userId: string) {
  try {
    localStorage.setItem(key(userId), "1");
  } catch {
    // nothing to remember it in
  }
}

/** The tour of the menu. Kept in this browser only: seen once per user per browser. */
export default function Tour({ userId, onClose }: { userId: string; onClose: () => void }) {
  const [index, setIndex] = useState(0);
  const [at, setAt] = useState<{ top: number; left: number } | null>(null);
  const step = STEPS[index];
  const last = index === STEPS.length - 1;

  const close = useCallback(() => {
    markSeen(userId);
    onClose();
  }, [userId, onClose]);

  // Beside the menu item it is about; centered when that item isn't on screen (phone).
  useLayoutEffect(() => {
    const el = step.target ? document.querySelector<HTMLElement>(`[data-tour="${step.target}"]`) : null;
    const box = el?.getBoundingClientRect();
    if (!el || !box || box.width === 0) {
      setAt(null);
      return;
    }
    el.classList.add("tour-target");
    setAt({ top: Math.max(12, box.top - 8), left: box.right + 14 });
    return () => el.classList.remove("tour-target");
  }, [step]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [close]);

  return (
    <div
      className={`tour-card ${at ? "" : "tour-card--center"}`}
      style={at ?? undefined}
      role="dialog"
      aria-label="Tour"
      aria-live="polite"
    >
      <div className="tour-step">
        {index + 1} of {STEPS.length}
      </div>
      <h3 className="tour-title">{step.title}</h3>
      <p className="tour-text">{step.text}</p>
      <div className="tour-actions">
        {!last && (
          <button type="button" className="btn btn--ghost btn--sm" onClick={close}>
            Skip
          </button>
        )}
        <span style={{ flex: 1 }} />
        {index > 0 && (
          <button type="button" className="btn btn--secondary btn--sm" onClick={() => setIndex(index - 1)}>
            Back
          </button>
        )}
        <button type="button" className="btn btn--primary btn--sm" autoFocus onClick={() => (last ? close() : setIndex(index + 1))}>
          {last ? "Done" : index === 0 ? "Show me around" : "Next"}
        </button>
      </div>
    </div>
  );
}
