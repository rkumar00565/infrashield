"""Engine-aware CIS results: make kube-bench's verdicts and fixes fit the Kubernetes engine on the node.

kube-bench checks one benchmark per engine, but some results only make sense for some setups. Examples:
an etcd certificate check on a k3s server that keeps its data in SQLite (no etcd at all), or a kubelet port check
that the node already passes. Its remediation text also speaks of one layout (static pod manifests, say) that would
be wrong, or harmful, on another engine.

This module, given the engine facts the helper printed (distribution, version, control plane or not, datastore,
listening ports, the kubelet's start line):
- re-checks results that do not fit the engine and marks them Not applicable or Pass, with the reason; kube-bench's
  own verdict is kept in the text, so nothing is hidden;
- writes the fix for THIS engine (which file, which key, which restart), and
- rates each fix: safe, needs your OK (what it can break), or blocked (it would break the node as it is).
Nothing here changes a server: InfraShield shows the steps; a person applies them.
"""
from __future__ import annotations

import re

from .models import Finding, Status

ENGINES = {
    "k3s": "k3s", "rke2": "RKE2", "kubeadm": "kubeadm", "microk8s": "MicroK8s", "unknown": "an unknown or managed engine",
}
COMPONENT = {"1.2": "kube-apiserver", "1.3": "kube-controller-manager", "1.4": "kube-scheduler", "4.2": "kubelet", "2": "etcd"}

# what a change can break, by flag: (verdict, why). verdict: safe | confirm | blocked
RISK = {
    "anonymous-auth": ("confirm", "Load balancers, probes or monitoring that call /healthz, /livez or /readyz without "
                                  "credentials will start failing. Check them first."),
    "service-account-extend-token-expiration": ("confirm", "Pods with old service-account tokens that do not refresh will "
                                  "start getting 401 errors after about an hour. Current client libraries refresh."),
    "authorization-mode": ("confirm", "A wrong mode locks out users and controllers. Keep Node,RBAC."),
    "enable-admission-plugins": ("confirm", "New admission plugins can reject pods that work today (for example "
                                  "AlwaysPullImages needs registry access at every start; EventRateLimit needs a config file)."),
    "protect-kernel-defaults": ("blocked", "The kubelet refuses to start unless the kernel already has the values it "
                                  "expects (vm.overcommit_memory=1, kernel.panic=10, kernel.panic_on_oops=1). Set those "
                                  "sysctls first, or the node goes NotReady."),
    "read-only-port": ("confirm", "Old metrics collectors that read port 10255 stop working."),
    "profiling": ("safe", "Turns off the /debug/pprof endpoints. Nothing normal uses them."),
    "audit-log-path": ("confirm", "Audit logs use disk space: also set audit-log-maxage/maxbackup/maxsize."),
    "audit-log-maxage": ("safe", "Only limits how long audit logs are kept."),
    "audit-log-maxbackup": ("safe", "Only limits how many audit log files are kept."),
    "audit-log-maxsize": ("safe", "Only limits audit log file size."),
    "tls-cipher-suites": ("confirm", "Very old clients that only speak removed ciphers can no longer connect."),
    "rotate-certificates": ("safe", "The kubelet renews its own client certificate."),
    "event-qps": ("safe", "Only changes how fast the kubelet records events."),
    "make-iptables-util-chains": ("safe", "The kubelet manages its iptables chains (default)."),
    "streaming-connection-idle-timeout": ("confirm", "Long idle kubectl exec / port-forward sessions are closed sooner."),
    "terminated-pod-gc-threshold": ("safe", "Only cleans up finished pods sooner."),
    "bind-address": ("confirm", "Binding to 127.0.0.1 hides the component's metrics from anything off the node."),
    "kubelet-certificate-authority": ("confirm", "The API server then verifies kubelet certificates: kubelets with "
                                  "self-signed serving certificates become unreachable for logs and exec."),
    "etcd-cafile": ("confirm", "A wrong CA file stops the API server from reaching etcd."),
}
KUBEADM_KEY = {"kube-apiserver": "apiServer", "kube-controller-manager": "controllerManager", "kube-scheduler": "scheduler"}
_FLAG = re.compile(r"--([a-z0-9][a-z0-9-]+)")
_VALUE = re.compile(r"set to (true|false|\d+)\b", re.I)


def _verdict(flag: str) -> tuple[str, str]:
    return RISK.get(flag, ("confirm", "Changes a Kubernetes component setting: test on one node first."))


def _restart(engine: str, comp: str, cp: bool) -> str:
    if engine == "k3s":
        return f"sudo systemctl restart {'k3s' if cp else 'k3s-agent'}   # API down ~30-60 s on a server; running pods keep running"
    if engine == "rke2":
        return f"sudo systemctl restart {'rke2-server' if cp else 'rke2-agent'}   # running pods keep running"
    if engine == "kubeadm":
        return ("# the kubelet restarts the static pod by itself within a minute" if comp != "kubelet"
                else "sudo systemctl restart kubelet   # running pods keep running")
    if engine == "microk8s":
        return "sudo snap restart microk8s   # API down briefly; running pods keep running"
    return ""


def fix_steps(engine: dict, title: str, section: str, cis_text: str) -> tuple[str, str, str]:
    """(engine-specific steps, verdict, impact) for one failing check."""
    e = engine.get("dist") or "unknown"
    cp = engine.get("controlplane") == "yes"
    comp = COMPONENT.get(section.split(".")[0] if section.startswith("2") else ".".join(section.split(".")[:2]), "")
    flags = _FLAG.findall(title)
    flag = flags[0] if flags else ""
    m = _VALUE.search(title)
    value = m.group(1).lower() if m else ""
    verdict, why = _verdict(flag)
    name = ENGINES.get(e, e)
    if not flag or not comp:
        return (f"Follow the CIS text below; on {name} apply it with the engine's own settings, not by hand-editing "
                "files the engine regenerates.", verdict, why)
    if e == "unknown":
        return (f"This setting belongs to {comp}. On managed Kubernetes (EKS, GKE, AKS …) the provider controls it: use "
                "the provider's cluster settings. Do not edit files on managed nodes by hand.", verdict, why)
    pair = f"{flag}={value}" if value else f"{flag}=<value>"
    if e in ("k3s", "rke2"):
        key = "kubelet-arg" if comp == "kubelet" else f"{comp}-arg"
        cfg = engine.get("config") or f"/etc/rancher/{e}/config.yaml"
        exists = engine.get("config_exists") == "yes"
        steps = (f"On {name}, set it in {cfg} ({'it exists: add to it' if exists else 'create the file'}). "
                 f"If the file already has a '{key}:' list, add the line to that list; a second '{key}:' key would "
                 f"replace the first and drop settings.\n\n{key}:\n  - \"{pair}\"\n\nThen restart:\n{_restart(e, comp, cp)}")
        if e == "k3s" and comp != "kubelet" and not cp:
            steps = f"This is a k3s agent: {comp} runs on the server. Make the change on the k3s server node."
    elif e == "kubeadm":
        if comp == "kubelet":
            steps = (f"On kubeadm, set it in the kubelet config /var/lib/kubelet/config.yaml (the KubeletConfiguration "
                     f"field for --{flag}), or add --{pair} to KUBELET_EXTRA_ARGS in /etc/default/kubelet "
                     f"(/etc/sysconfig/kubelet on RHEL). Then:\n{_restart(e, comp, cp)}")
        else:
            steps = (f"On kubeadm, edit /etc/kubernetes/manifests/{comp}.yaml and add under 'command:':\n    - --{pair}\n"
                     f"{_restart(e, comp, cp)}\nAlso add it to the kubeadm ClusterConfiguration ("
                     f"{KUBEADM_KEY.get(comp, comp)}.extraArgs), "
                     "or the next 'kubeadm upgrade' puts the old value back.")
    else:  # microk8s
        steps = (f"On MicroK8s, add --{pair} to /var/snap/microk8s/current/args/{comp}, then:\n{_restart(e, comp, cp)}")
    if not value:
        steps += "\n\nChoose the value from the CIS text below."
    return steps, verdict, why


def adjust(f: Finding, engine: dict, raw_status: str, role: str) -> Finding:
    """Re-check one kube-bench result against the engine; returns the (possibly changed) finding."""
    e, ds = engine.get("dist") or "", engine.get("datastore") or ""
    ports = set((engine.get("ports") or "").split())
    title = f.title.lower()
    section = f.component.split()[0] if f.component else ""
    note = None
    if f.status not in (Status.FAIL, Status.NOT_TESTED):
        pass                                                   # passes and kube-bench's own skips stay as they are
    elif ds and ds != "etcd" and (role == "etcd" or "etcd" in title):
        where = "an external datastore: check that server instead" if ds == "external" else f"{ds}, not etcd"
        f.status, note = Status.NOT_APPLICABLE, f"no etcd on this node: {ENGINES.get(e, e)} keeps its data in {where}"
    elif "read-only-port" in title and f.status == Status.FAIL and "10255" not in ports and \
            ("read-only-port=0" in (engine.get("kubelet") or "") or e in ("k3s", "rke2")):
        f.status, note = Status.PASS, "verified on the node: the kubelet read-only port is off (nothing listens on 10255)"
    elif engine.get("controlplane") == "no" and role in ("master", "controlplane", "etcd"):
        f.status, note = Status.NOT_APPLICABLE, "this node runs no control plane (worker node)"
    if f.actual.startswith("failed to run:") and ', output: ""' in f.actual:
        f.actual = "not set on the command line, so the default applies (" + f.actual + ")"
    if note:
        f.actual = f"InfraShield: {note}. kube-bench said {raw_status}" + (f": {f.actual}" if f.actual else "")
    if f.status == Status.FAIL:
        steps, verdict, why = fix_steps(engine, f.title, section, f.evidence)
        f.evidence = f"{steps}\n\n---\nCIS benchmark text:\n{f.evidence}"
        f.expected = f"{role}|{verdict}|{why}"
    else:
        f.expected = f"{role}||"
    return f
