import Sidebar from "./Sidebar";
import ExecutionScanNotice from "./ExecutionScanNotice";

export default function Layout({ children }) {
  return (
    <div className="app-layout app-shell">
      <Sidebar />
      <main className="app-main" id="main">
        <ExecutionScanNotice />
        {children}
      </main>
    </div>
  );
}
