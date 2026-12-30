import { Link } from "react-router-dom";
import MspLog from "../components/settings/MspLog";
import { useMspCustomers } from "../hooks/useMsp";

export default function CustomerLog() {
  const { data: customers } = useMspCustomers();
  return (
    <section>
      <div className="page-header">
        <div>
          <h1>Activity at customers</h1>
          <p className="page-subtitle">
            What your staff viewed and changed in customer organizations. Kept for a year. <Link to="/customers">Back to customers</Link>
          </p>
        </div>
      </div>
      <MspLog endpoint="/msp/log" customers={customers ?? []} />
    </section>
  );
}
