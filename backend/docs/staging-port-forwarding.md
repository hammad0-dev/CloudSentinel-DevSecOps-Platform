# Local staging access

The API manages one `kubectl port-forward` process per successfully deployed
project. Port `18000 + projectId` forwards to the project's Service port 80 in
`cloudsentinel-p-<id>`. The forwards bind to `0.0.0.0` for access from the host
outside Linux. Each application remains available through its own port.

Successful deployments start the forward. API startup reconciles existing successful
deployments and retries every ten seconds, recovering from pod replacements.
Authenticated history and report responses include `browser_port`; the frontend
uses the API hostname and that port for the staging link. Recorded staging URLs
and DAST targets retain the internal NodePort address. These local forwards serve
the current deployment, not immutable historical previews.

Keep the API and Minikube running. When using a remote IDE/SSH environment, expose
the project's assigned port to the browser machine using IDE/SSH forwarding, just
as the API port is exposed. Local Windows/WSL localhost forwarding can expose
these ports automatically. This does not publish a website to the public internet.

## DAST failure cleanup

If the normal pipeline's baseline DAST exhausts its retries, or its enabled Active
DAST stage fails, the orchestrator removes the execution's Kubernetes Deployment
and Service. Deployment deletion cascades to its pods. Namespace ownership,
latest successful execution and live application image are checked first; a
replaced workload is refused. The namespace and unrelated resources remain.
Successful cleanup records `REMOVED` for the removed application's successful
history records and stops forwarding, so the frontend hides the live link.
Deletion failures are included with the original DAST error. A completed scan
with findings alone does not trigger deletion; existing scan failure rules apply.
Commissioning fixture runtimes retain their separate cleanup lifecycle.
