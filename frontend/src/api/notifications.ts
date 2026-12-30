// GET /notifications — see backend app/routers/notifications.py.
export interface AppNotification {
  id: string;
  kind:
    | "domain_detected"
    | "dkim_selector_detected"
    | "msp_request"
    | "protection_proposal"
    | "policy_changed"
    | "policy_stepped_back"
    | "protection_attention";
  title: string;
  detail: string;
  link_path: string;
  created_at: string;
  resolved_at: string | null;
  resolved_reason: "handled" | "dismissed" | null;
}
