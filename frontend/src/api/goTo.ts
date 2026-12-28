// A full page load: the sign-in pages and the app are separate builds, and
// the server only hands out the app once there's a session.
export function goTo(path: string) {
  window.location.replace(path);
}
