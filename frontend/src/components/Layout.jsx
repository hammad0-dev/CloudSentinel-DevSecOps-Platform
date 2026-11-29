import { useLocation } from "react-router-dom";
import Sidebar from "./Sidebar";
import ExecutionScanNotice from "./ExecutionScanNotice";
import { PanelBoundary } from "./ui";

export default function Layout({ children }) {
  const { pathname } = useLocation();
  return (
    <div className="app-layout app-shell">
      <Sidebar />
      <main className="app-main" id="main">
        <ExecutionScanNotice />
        <PanelBoundary key={pathname} label="This page">{children}</PanelBoundary>
      </main>
    </div>
  );
}
