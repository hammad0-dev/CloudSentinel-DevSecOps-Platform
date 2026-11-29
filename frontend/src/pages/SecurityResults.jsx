// Security Results > SAST / DAST: the shared project selector above the per-project results page, so the
// results are reachable from the navigation (and the dashboard) without knowing a project id.
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { ProjectSelector, SelectionGate } from "../components/ui";
import SASTResults from "./SASTResults";
import DASTResults from "./DASTResults";

const PAGES = { sast: SASTResults, dast: DASTResults };

export default function SecurityResults({ kind }) {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id });
  const Page = PAGES[kind];
  return <div className="space-y-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <p className="text-sm text-[var(--text-secondary)]">Security Results · {kind.toUpperCase()}</p>
      <ProjectSelector selection={selection} />
    </div>
    <SelectionGate selection={selection}>
      {selection.projectId ? <Page key={selection.projectId} projectId={selection.projectId} /> : null}
    </SelectionGate>
  </div>;
}
