import { useEffect, useState, type FormEvent } from "react";
import { ApiError } from "../../api/client";
import {
  useServerSettingsActions, type ServerSettingField, type ServerSettings, type ServerSettingsSection as Section, type SettingValue,
} from "../../hooks/useServerSettings";
import CopyValue from "../CopyValue";
import { FIELD_TEXT, SECTION_TEXT, fieldApplies } from "./serverSettingsText";

export default function ServerSettingsSection(
  { settings, section, onDirty }: { settings: ServerSettings; section: Section; onDirty?: (dirty: boolean) => void },
) {
  const { save, test } = useServerSettingsActions();
  // Only what was edited here: everything else shows the server's value.
  const [draft, setDraft] = useState<Record<string, SettingValue>>({});
  const text = SECTION_TEXT[section.id];
  const editable = !settings.locked && !!settings.unlocked_until;
  const dirty = Object.keys(draft).length > 0;
  useEffect(() => onDirty?.(dirty), [dirty, onDirty]);

  const current = (key: string) => (key in draft ? draft[key] : section.fields.find((f) => f.key === key)?.value);
  const source = current("hosted_reports_source");
  const passwordAgain = ["hosted_reports_imap_host", "hosted_reports_imap_port", "hosted_reports_imap_username"].some((key) => key in draft);
  const edit = (key: string, value: SettingValue) => { save.reset(); setDraft((d) => ({ ...d, [key]: value })); };

  function submit(e: FormEvent) {
    e.preventDefault();
    test.reset();
    save.mutate({ section: section.id, values: draft }, { onSuccess: () => setDraft({}) });
  }

  return (
    <form className="card" onSubmit={submit} style={{ marginBottom: "1rem" }} aria-label={text.title}>
      <h3 className="section-title">{text.title}</h3>
      <p className="section-hint">
        {text.hint}{" "}
        <a href={text.docs} target="_blank" rel="noopener noreferrer">How to set this up</a>
      </p>
      {section.id === "microsoft" && <RedirectUri app="mail access" value={settings.redirect_uris.entra_mail} />}
      {section.id === "microsoft" && <RedirectUri app="sign-in" value={settings.redirect_uris.entra_sso} />}
      {section.id === "google" && <RedirectUri app="sign-in" value={settings.redirect_uris.google_sso} />}

      {section.fields.filter((f) => fieldApplies(f.key, source)).map((field) => (
        <SettingField
          key={field.key} field={field} value={current(field.key) ?? null} edited={field.key in draft}
          disabled={!editable || field.source === "environment"} onChange={(value) => edit(field.key, value)}
          enterAgain={field.key === "hosted_reports_imap_password" && passwordAgain}
        />
      ))}

      {section.id === "cloudflare" && <OutboundAddresses />}

      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginTop: "0.5rem" }}>
        <button className="btn btn--primary btn--sm" disabled={!editable || !dirty || save.isPending}>
          {save.isPending ? "Saving…" : "Save"}
        </button>
        {section.testable && (
          <button
            type="button" className="btn btn--secondary btn--sm" disabled={dirty || test.isPending}
            title={dirty ? "Save first: the test uses the saved values" : undefined}
            onClick={() => test.mutate(section.id)}
          >
            {test.isPending ? "Testing…" : "Test"}
          </button>
        )}
      </div>

      <div role="status">
        {save.isSuccess && !dirty && <div className="alert alert--good" style={{ margin: "0.75rem 0 0" }}>Saved.</div>}
        {save.isError && <Problem error={save.error} fallback="couldn't save" />}
        {test.isError && <Problem error={test.error} fallback="couldn't run the test" />}
        {test.data?.results.map((result) => (
          <div key={result.name} className={`alert ${result.ok ? "alert--good" : "alert--critical"}`} style={{ margin: "0.75rem 0 0" }}>
            <strong>{result.name}:</strong> {result.message}
          </div>
        ))}
      </div>
    </form>
  );
}

function Problem({ error, fallback }: { error: Error; fallback: string }) {
  return (
    <div className="alert alert--critical" style={{ margin: "0.75rem 0 0" }}>
      {error instanceof ApiError ? error.message : fallback}
    </div>
  );
}

// For a token that only works from certain IP addresses.
function OutboundAddresses() {
  const { outboundAddresses: lookup } = useServerSettingsActions();
  return (
    <div style={{ marginBottom: "0.9rem", maxWidth: "36rem" }}>
      <div className="field-label">This server's outgoing IP addresses</div>
      {lookup.data ? (
        lookup.data.addresses.length ? (
          <>
            {lookup.data.addresses.map((address) => <CopyValue key={address} value={address} />)}
            <div className="section-hint" style={{ margin: "0.25rem 0 0" }}>
              Allow these on the token if you limit it to IP addresses. Seen by Cloudflare in {lookup.data.tries} connections just now.
              {lookup.data.may_change && " Azure can use others too and change them; redeploy the template with fixedOutboundIp for one fixed address."}
            </div>
            <button type="button" className="btn btn--secondary btn--sm" style={{ marginTop: "0.4rem" }} disabled={lookup.isPending} onClick={() => lookup.mutate()}>
              {lookup.isPending ? "Asking…" : "Ask again"}
            </button>
          </>
        ) : (
          <div className="section-hint" style={{ margin: "0.25rem 0 0" }}>Couldn't find them: Cloudflare didn't answer.</div>
        )
      ) : (
        <button type="button" className="btn btn--secondary btn--sm" disabled={lookup.isPending} onClick={() => lookup.mutate()}>
          {lookup.isPending ? "Asking…" : "Show"}
        </button>
      )}
      {lookup.isError && <Problem error={lookup.error} fallback="couldn't ask" />}
    </div>
  );
}

function RedirectUri({ app, value }: { app: string; value: string }) {
  return (
    <div style={{ marginBottom: "0.9rem" }}>
      <div className="field-label">Redirect URI for the {app} app</div>
      <CopyValue value={value} />
    </div>
  );
}

function SettingField({ field, value, edited, disabled, onChange, enterAgain }: {
  field: ServerSettingField; value: SettingValue; edited: boolean; disabled: boolean; onChange: (value: SettingValue) => void; enterAgain: boolean;
}) {
  const text = FIELD_TEXT[field.key] ?? { label: field.env_name };
  const id = `setting-${field.key}`;
  const fromEnv = field.source === "environment";
  const helpId = `${id}-help`;
  const placeholder = field.secret && field.is_set && !edited ? (enterAgain ? "Enter it again" : "Saved (not shown)") : "";
  const common = { id, disabled, "aria-describedby": helpId, className: "input", style: field.kind === "text" ? { width: "100%" } : undefined };

  if (field.kind === "boolean") {
    return (
      <div style={{ marginBottom: "0.9rem" }}>
        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <input id={id} type="checkbox" checked={!!value} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
          {text.label}
        </label>
        {text.help && <p className="section-hint" style={{ margin: "0.25rem 0 0" }}>{text.help}</p>}
        {fromEnv && <FromEnvironment name={field.env_name} />}
      </div>
    );
  }

  return (
    <div style={{ marginBottom: "0.9rem", maxWidth: "36rem" }}>
      <label className="field-label" htmlFor={id}>{text.label}</label>
      {field.kind === "choice" ? (
        <select {...common} value={String(value ?? "")} onChange={(e) => onChange(e.target.value)}>
          {(field.options ?? []).map((option) => <option key={option} value={option}>{text.options?.[option] ?? option}</option>)}
        </select>
      ) : text.multiline ? (
        <textarea
          {...common} rows={4} spellCheck={false} placeholder={placeholder} value={String(value ?? "")}
          onChange={(e) => onChange(e.target.value)}
        />
      ) : (
        <input
          {...common} type={field.secret ? "password" : field.kind === "number" ? "number" : "text"}
          autoComplete={field.secret ? "new-password" : "off"} spellCheck={false} placeholder={placeholder}
          value={String(value ?? "")}
          onChange={(e) => onChange(field.kind === "number" && e.target.value !== "" ? Number(e.target.value) : e.target.value)}
        />
      )}
      <div id={helpId} className="section-hint" style={{ margin: "0.25rem 0 0" }}>
        {fromEnv ? <FromEnvironment name={field.env_name} /> : text.help}
        {field.secret && field.source === "saved" && !disabled && (
          edited && value === null ? " Will be removed when you save." : (
            <> <button type="button" className="link-button" onClick={() => onChange(null)}>Remove</button></>
          )
        )}
      </div>
    </div>
  );
}

function FromEnvironment({ name }: { name: string }) {
  return <span className="section-hint">Set by the server's environment (<code>{name}</code>).</span>;
}
