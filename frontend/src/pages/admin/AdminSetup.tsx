import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowLeft, ArrowRight, Check } from "lucide-react";
import ServerSettingsSection from "../../components/admin/ServerSettingsSection";
import UnlockSettings from "../../components/admin/UnlockSettings";
import { SECTION_TEXT } from "../../components/admin/serverSettingsText";
import { useServerSettings, useServerSettingsActions, valueOf } from "../../hooks/useServerSettings";

export default function AdminSetup() {
  const { data: settings } = useServerSettings();
  const { finishWizard } = useServerSettingsActions();
  const [step, setStep] = useState(0);
  const navigate = useNavigate();
  if (!settings) return <p className="muted">Loading…</p>;

  const last = settings.sections.length;
  const section = settings.sections[step];
  const hasReportMailbox = !!valueOf(settings, "hosted_reports_mailbox_address")?.is_set;
  const finish = () => finishWizard.mutate(undefined, { onSettled: () => navigate("/admin") });

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Set up this server</h1>
          <p className="page-subtitle">Everything here is optional, and you can change it later under Server settings.</p>
        </div>
        <button className="btn btn--ghost btn--sm" onClick={finish}>Skip setup</button>
      </div>
      <div className="chip-row" style={{ marginBottom: "1.5rem" }}>
        {[...settings.sections.map((s) => SECTION_TEXT[s.id].title), "Done"].map((label, i) => (
          <span key={label} className={`badge ${i === step ? "badge--good" : "badge--neutral"}`} style={i > step ? { opacity: 0.5 } : undefined}>
            {i < step && <Check size={12} aria-hidden="true" />}
            {i + 1}. {label}
          </span>
        ))}
      </div>
      {section ? (
        <>
          {settings.locked ? (
            <div className="alert alert--neutral">
              These settings are read-only here (<code>SERVER_SETTINGS_LOCKED</code>). Change them in the server's environment.
            </div>
          ) : <UnlockSettings state={settings} />}
          <ServerSettingsSection key={section.id} settings={settings} section={section} />
        </>
      ) : (
        <div className="card" style={{ marginBottom: "1rem" }}>
          <h3 className="section-title">You're done</h3>
          {hasReportMailbox ? (
            <p className="section-hint">Next: create an organization and add its first admin.</p>
          ) : (
            <div className="alert alert--warning" style={{ margin: 0 }}>
              There's no report mailbox. Every organization then needs a mailbox of its own before it gets any reports.
            </div>
          )}
        </div>
      )}
      <div style={{ display: "flex", justifyContent: "space-between" }}>
        <button className="btn btn--secondary" disabled={step === 0} onClick={() => setStep(step - 1)}><ArrowLeft /> Back</button>
        {step < last ? (
          <button className="btn btn--primary" onClick={() => setStep(step + 1)}>Next <ArrowRight /></button>
        ) : (
          <button className="btn btn--primary" disabled={finishWizard.isPending} onClick={finish}>To organizations</button>
        )}
      </div>
    </section>
  );
}
