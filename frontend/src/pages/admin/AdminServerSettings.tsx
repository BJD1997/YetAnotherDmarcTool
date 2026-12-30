import { useEffect } from "react";
import { Link } from "react-router-dom";
import ServerSettingsSection from "../../components/admin/ServerSettingsSection";
import UnlockSettings from "../../components/admin/UnlockSettings";
import { markChangesSeen, useServerSettings } from "../../hooks/useServerSettings";

function KeyRotation({ remaining, unreadable }: { remaining: number; unreadable: number }) {
  return (
    <div className={`alert ${remaining || unreadable ? "alert--warning" : "alert--good"}`}>
      {remaining > 0
        ? `${remaining} stored secret${remaining === 1 ? " still uses" : "s still use"} an old FERNET_KEY. The server moves them to the new key by itself, within a day. Keep the old key until then.`
        : "Every stored secret uses the new FERNET_KEY. You can remove the old key from the environment."}
      {unreadable > 0 && ` ${unreadable} can't be read with any key you've set: add the key they were saved with, or save them again.`}
    </div>
  );
}

export default function AdminServerSettings() {
  const { data: settings, isError } = useServerSettings();

  useEffect(() => { if (settings) markChangesSeen(settings); }, [settings]);

  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Server settings</h1>
          <p className="page-subtitle">
            For every organization on this server. {!settings?.locked && <Link to="/admin/setup">Go through them step by step</Link>}
          </p>
        </div>
      </div>
      {isError && <div className="alert alert--critical">Couldn't load the settings.</div>}
      {!settings ? !isError && <p className="muted">Loading…</p> : (
        <>
          {settings.key_rotation && <KeyRotation {...settings.key_rotation} />}
          {settings.locked ? (
            <div className="alert alert--neutral">
              These settings are read-only here (<code>SERVER_SETTINGS_LOCKED</code>). Change them in the server's environment.
            </div>
          ) : <UnlockSettings state={settings} />}
          {settings.sections.map((section) => <ServerSettingsSection key={section.id} settings={settings} section={section} />)}
          <div className="card">
            <h3 className="section-title">Changes</h3>
            {settings.changes.length === 0 ? <p className="section-hint">Nothing changed here yet.</p> : (
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>When</th><th>Who</th><th>IP address</th><th>Setting</th><th>Change</th></tr></thead>
                  <tbody>
                    {settings.changes.map((change, i) => (
                      <tr key={i}>
                        <td>{new Date(change.changed_at).toLocaleString()}</td>
                        <td>{change.actor_email}</td>
                        <td>{change.ip_address ?? "—"}</td>
                        <td><code>{change.env_name}</code></td>
                        <td>{change.action === "set" ? "Changed" : "Removed"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
