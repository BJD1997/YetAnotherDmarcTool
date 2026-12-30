import SignInEventsSection from "../../components/settings/SignInEventsSection";

export default function AdminSignIns() {
  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Admin sign-ins</h1>
          <p className="page-subtitle">
            Every sign-in attempt and password change of a platform admin account. Sign-ins to an organization are
            in that organization's own Sign-in activity.
          </p>
        </div>
      </div>
      <SignInEventsSection endpoint="/admin/sign-in-events" />
    </section>
  );
}
