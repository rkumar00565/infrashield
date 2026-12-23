# InfraShield

Internal, agentless security assessment tool for Linux servers. It connects over SSH with a key (never a password), collects read-only facts, evaluates 178 rules, optionally runs Lynis and Trivy if they are already installed on the host, and writes a standalone HTML report.

> **Status:** 164 automated tests pass. It has been run for real against one Linux server and one k3s cluster (scans, reports, the web UI, the one-command setup, and a Kubernetes fix). **Not yet tested on a real server:** applying *host* fixes (they are tested in a sandbox and against a fake SSH server only).

## Start here (plain-language guide, about 10 minutes)

**What InfraShield does.** It looks at your servers and Kubernetes clusters, tells you what is unsafe (for example "root can log in with a password"), and can fix some of it safely. It only *reads* until you approve a fix.

**What you need**
- One computer to run InfraShield (a laptop is fine) with [uv](https://docs.astral.sh/uv/) installed.
- Admin (root / `sudo`) access on each server you want to check, just once, for the setup.
- For Kubernetes: the machine you run the setup on must be the control-plane (master) node.

**Steps**
1. **Install and start InfraShield** on your computer:
   ```bash
   git clone git@github.com:rkumar00565/infrashield.git && cd infrashield
   uv venv && uv pip install -e ".[dev]"
   uv run infrashield ui add-user alice      # prints your sign-in token: copy it, it is shown once
   uv run infrashield ui add-user bob        # optional second admin (needed only with --four-eyes)
   uv run infrashield ui serve               # open http://127.0.0.1:8800
   ```
2. **Sign in** with the token. Open **SSH keys** and press the button to create the keys InfraShield uses instead of passwords.
3. **Connect a server the easy way:** open **One-command setup**, type the web address the server will use to reach InfraShield (it must start with `https://`; for a test on the same machine, `http://localhost:8800` is allowed) and press *Generate*. Copy the script to the server and run:
   ```bash
   sh infrashield-setup.sh detect     # only shows what it found, changes nothing
   sudo sh infrashield-setup.sh       # asks first, then connects the server
   ```
   It works out by itself whether the machine is a plain Linux server or also a Kubernetes master, and connects both.
   *If the server cannot reach InfraShield* (a firewall, for example): run it as `sudo INFRASHIELD_BUNDLE=/tmp/bundle.json sh infrashield-setup.sh -y`, copy `/tmp/bundle.json` to a machine that can reach InfraShield and send it as shown in section 10c.
4. **Scan.** Open **Manage hosts** or **Manage Kubernetes** and press *Scan*. The page refreshes by itself.
5. **Read the results.** Start with *critical* and *high*. The **Overview** page shows the whole picture.
6. **Fix.** At the top of the scan results, press **Fix servers…** or **Fix <cluster>…**. InfraShield lists exactly what it would change and warns about anything that could break an application. Untick what you want to leave out, then press **Fix now**. A live console shows every step, a failed check is rolled back automatically, and InfraShield scans again at the end so you see what is fixed. That is the whole flow: **scan, look, Fix now, watch**. *Save as a plan for later* and the approval steps are still there when you need them (see *Fixing in the web UI* below).

**Words used in the app**
| Word | Meaning |
|---|---|
| Host | A Linux server |
| Cluster / control plane | A Kubernetes system / the master node that runs it |
| Scan | A read-only check; changes nothing |
| Finding | Something that failed a check |
| Severity | How serious: critical, high, medium, low |
| Host key / pinning | The server's identity card. InfraShield remembers it so nobody can pretend to be your server |
| Token | A secret code that proves who you are. Shown once, so copy it |
| Read-only kubeconfig | A key file that lets InfraShield look at a cluster but not change it |
| Four-eyes | Optional (`ui serve --four-eyes`): the person who asks for a fix cannot approve it. Off by default |

**Something went wrong?** See *Help & guide → Troubleshooting* inside the app.

## What it looks like

Screenshots use demo data, not a real environment: fake hosts `web1`, `node1` and `k3s-node-1`, cluster `k1`, and admins `alice`, `ravi` and `demo`.

**Overview**: every host and cluster, riskiest first, with a "Get started" checklist.
![Overview](docs/screenshots/overview.png)

**Scan results**: each row says which host or Kubernetes cluster it belongs to; filter by target; skip what you accept.
![Scan results](docs/screenshots/scan-results.png)

**Applications**: what runs on each server and its known vulnerabilities (show-only, skippable).
![Applications](docs/screenshots/applications.png)

**Kubernetes cluster**: nodes, pods (risky ones first), images and threats.
![Kubernetes](docs/screenshots/kubernetes.png)

**Container images**: known vulnerabilities in each image on the cluster's nodes, worst first. Filter by severity, see which version fixes each one, and skip what you accept. This page only shows problems: to fix one, rebuild the image on a patched base and redeploy it. Trivy is downloaded for the scan and deleted afterwards.
![Container images](docs/screenshots/container-images.png)

**Host page**: services and open ports; offers to add the cluster when the host is a Kubernetes master.
![Host](docs/screenshots/host.png)

**Fix preview**: every change InfraShield would make, with an *Include* tick box to leave items out, and why the rest are left out.
![Fix preview](docs/screenshots/fix-preview.png)

**Applying a fix**: *Fix now* opens a live progress bar and console; afterwards the host is scanned again and *Continue* opens the new results.
![Apply console](docs/screenshots/job-console.png)

**When a fix fails**: the job is marked *failed* and a red box lists each problem and what to do next (here: fix access was turned off on the server).
![Failed fix](docs/screenshots/job-failed.png)

**Fixes**: fixes saved for later (*Fixes not applied yet*), each with Open → Fix now. With `--four-eyes` this is *Action needed*, with a count in the menu.
![Fixes](docs/screenshots/fixes.png)

**CIS Kubernetes Benchmark**: kube-bench results per node and CIS section, with pass rate, trend and the failing checks.
![CIS benchmark](docs/screenshots/cis.png)

**CIS Fix now.** Tick the fixes to apply (safe ones are ticked already), confirm the *needs your OK* ones, and press **Fix now**. Each fix is applied the engine's way, with a health check, a backup and a rollback if the engine does not come back healthy:

![CIS Fix now](docs/screenshots/cis-fix.png)

**Help: accounts and permissions.** Which account InfraShield needs on each server, for scans and for fixes:

![Help: accounts and permissions](docs/screenshots/help.png)

### Open the UI by the server's IP address

By default the UI only listens on the machine it runs on (`127.0.0.1`). To open it from another computer using the server's IP:

```bash
infrashield ui add-user YOURNAME          # once, prints your login token
infrashield ui serve --host 0.0.0.0 --tls-self-signed
```

It prints the addresses to use, for example `https://203.0.113.10:8800`. The first time, the browser warns about the self-made certificate; accept it once (or use `--tls-cert FILE --tls-key FILE` with your own). Also open port 8800 in the server firewall, ideally only to your office or VPN addresses. If the port connects but no page appears, read the console: `ui serve` now logs every request (`--log-level info`, the default; `debug` for more) and says why a request was refused. `Invalid HTTP request received` means the browser used `https://` against a plain-HTTP UI, or the reverse. `Refused request with Host ...` means you must add `--allow-host`. Without TLS the UI shows a warning, because tokens would travel unencrypted. Any IP address works (including a public IP your cloud provider maps to the server); a host name must be added with `--allow-host NAME`.

## Accounts and permissions on your servers

InfraShield always logs in with its SSH key only. It never asks for, stores or uses a password, and it refuses `root`. Pick one of two options per host.

### Option 1: dedicated accounts (recommended for client servers)

The onboarding script creates them: `sudo sh infrashield-onboard.sh install`.

| Account | Used for | What it may do |
|---|---|---|
| `infrashield` | Scans | A normal user that logs in with the key only. Its sudo is limited to a fixed list of **read-only helpers** in `/usr/local/libexec/infrashield/`, which are root-owned and checked with `visudo`. Examples: read the sshd config, list security updates, list firewalld's open ports, run kube-bench, Lynis and Trivy. It cannot run anything else as root, so a scan cannot change the server. |
| `infrashield-fix` | Fixes | **Off by default.** `enable-remediation` turns it on and `disable-remediation` turns it off. Its sudo allows exactly one command: the `apply` helper (check, apply or rollback). That helper only makes allowlisted, reversible changes, with a backup first. It **cannot make CIS fixes**; use option 2 for those. |

### Option 2: an existing account with sudo (for example `rocky`)

Set **SSH username** on the host page. That one account is used for scans *and* fixes, CIS fixes included.

| Need | Detail |
|---|---|
| Login | The InfraShield public key in that account's `~/.ssh/authorized_keys`. **Test connection** shows the exact line to add. |
| sudo | **Passwordless**, for example `rocky ALL=(ALL) NOPASSWD: ALL` |
| Not allowed | `root` |

Trade-off: the account can do anything as root. Use it on servers your own team runs, and keep the key safe.

### Kubernetes clusters

- **Scan:** a read-only kubeconfig. The setup script creates a narrow service account that can list resources but cannot read secrets.
- **Fix:** a separate kubeconfig that is allowed to change resources, added on the cluster's fix page.
- **CIS benchmark and container-image scans** run on each node over SSH, with option 1 or 2.

### Quick choice

- **Scan only:** option 1 with fixes left off.
- **Scan and host fixes:** option 1, with fixes on while you fix.
- **Scan, host fixes and CIS fixes:** option 2, a dedicated sudo account.

## Where things run

| Machine | What runs there |
|---|---|
| **Operator machine** (your laptop or a jump box) | The `infrashield` CLI, the SQLite database, the private SSH key, the reports. Everything except the one-time onboarding script. |
| **Each client server** (target) | Only `onboard.sh`, once, as root. After that InfraShield just logs in over SSH. No agent, no daemon, no open ports are added. |
| **Kubernetes cluster** (optional) | `kubectl apply -f infrashield-rbac.yaml` once. Then add a `clusters:` entry to the inventory (section 3c). |

## 0. Web UI (easiest way to use InfraShield)

```bash
uv run infrashield ui add-user alice            # prints a one-time access token; an admin can approve their own fixes; add --four-eyes to `ui serve` to require a second admin
uv run infrashield ui add-user vic --role viewer  # read-only
uv run infrashield ui serve                     # http://127.0.0.1:8800
```
In the browser: sign in with the token, then
1. **Setup**: one click creates the SSH keys (assessment key + separate fix key).
1b. **One-command setup**: generates a script that, run on a server, detects Linux and Kubernetes and connects both (section 10c). Or use the manual steps below.
2. **Manage hosts / Manage Kubernetes**: each has its own guide, status table and Scan / Results / Fix buttons. **Add host**: address, SSH port, **SSH username** (default `infrashield`; any existing non-root account whose `authorized_keys` has the InfraShield key also works, and the onboarding script creates the account if it is missing) and name (or paste many). The username can be changed later on the host page (*Save username*); root is refused. The page walks you through: download the onboarding script for the server owner, fetch and **confirm the host-key fingerprint**, test the connection, scan.
3. **Add Kubernetes**: download the read-only RBAC manifest, upload a kubeconfig (stored 0600; exec plugins and insecure TLS are rejected).
4. **Scan** from the dashboard (everything, a group, or one host/cluster); results, HTML/PDF/CSV, and "compare with previous scan" are one click.
5. **Fix vulnerabilities**: preview the automatic fixes, untick what you want to leave out, create a plan, approve it and apply it, with automatic rollback (see *Fixing in the web UI* below). Rollback is also a button. Hosts and clusters can be deleted from their page or the dashboard (type the name to confirm; history is kept; a host in an open fix plan cannot be deleted).

Security: the server binds to 127.0.0.1 only. For team access use an SSH tunnel (`ssh -L 8800:127.0.0.1:8800 operator-box`), a TLS reverse proxy plus `--allow-host your.name`, or `--host 0.0.0.0 --tls-self-signed` (see *Open the UI by the server's IP address*). Tokens are stored hashed, sessions are signed HttpOnly/SameSite=Strict cookies with CSRF tokens, there is no JavaScript, and the UI never accepts passwords, private-key text or free-text key paths. Viewers cannot change anything. Admins manage users on the **Users** page (create, reset token, change role, delete); tokens are shown once, role changes and deletions apply to live sessions immediately, and you cannot delete or demote yourself or the last admin. The **Audit** page (admins) shows who did what: filter by user, action prefix or text, page back through history, download CSV. The UI can't edit or delete audit entries. The UI runs everything the CLI does, with the signed-in user recorded in the audit log (this is what makes approvals, and the optional four-eyes rule, meaningful). Limits: running jobs live in memory (a server restart forgets their progress page, not the results); only the built-in fixes can be applied, manual items are listed as "manual".

## 1. Install (operator machine)

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone git@github.com:rkumar00565/infrashield.git
cd infrashield
uv venv
uv pip install -e ".[dev]"
uv run pytest            # expect: 164 passed
uv run infrashield --help
```

All commands below are run from the repo directory as `uv run infrashield ...` (or activate `.venv` and drop `uv run`).

Data lives in `.infrashield/infrashield.db` (SQLite) by default. Override with `--db PATH` or the `INFRASHIELD_DB` environment variable. Put `--db` **after** the subcommand, e.g. `infrashield scan --db x.db`.

## 2. Create the InfraShield SSH key (operator machine, once)

```bash
uv run infrashield keygen
# private key: .infrashield/keys/id_ed25519   (mode 0600, never leaves this machine)
# public key:  .infrashield/keys/id_ed25519.pub
```

It refuses to overwrite an existing key. Back the private key up securely; anyone holding it can log in to onboarded servers (restrict logins by source IP with `--source` in the next step).

## 3. Onboard each client server

**3a. Generate the script (operator machine):**

```bash
uv run infrashield onboard script \
  --pubkey .infrashield/keys/id_ed25519.pub \
  --source 203.0.113.10 \
  --out onboard.sh
```

`--source` (optional but recommended) limits SSH logins with this key to your IPs/CIDRs (comma-separated). `--user` changes the account name (default `infrashield`).

**3b. Client reviews and runs it (on the target server, as root):**

```bash
sh onboard.sh install     # create account, key, helpers, sudo allowlist
sh onboard.sh revoke      # remove all access again
```

`install` does exactly this, and nothing else:
1. Creates user `infrashield` with a locked password (key login only).
2. Authorises your public key with port/X11/agent forwarding and PTY disabled (and `from=` if you gave `--source`).
3. Installs eight fixed root-owned helpers in `/usr/local/libexec/infrashield/`: `sshd-config`, `empty-passwords`, `run-lynis`, `run-trivy`, `nginx-config` (`nginx -T`) and `haproxy-config` (prints `/etc/haproxy/haproxy.cfg` and `conf.d/*.cfg`), `rke2-perms` (`stat` on RKE2 files) and `rke2-config` (prints `/etc/rancher/rke2/config.yaml*` with token/secret/password lines removed).
4. Adds `/etc/sudoers.d/infrashield` allowing sudo for **only those eight helpers, with no arguments**. It is checked with `visudo -cf` before installing.
5. Prints the server's SSH host key fingerprints. **Ask the client to send these to you** (use a channel other than the SSH connection itself).

It does not change `sshd_config`, open ports, or install scanners.

**3c. Kubernetes (optional, for cluster-level checks):**

```bash
uv run infrashield onboard k8s --out infrashield-rbac.yaml     # operator machine
kubectl apply -f infrashield-rbac.yaml                         # cluster admin, after reviewing it
```
The ClusterRole is read-only and lists exactly what InfraShield reads: nodes, namespaces, pods, services, service accounts, RBAC objects, network policies and ingresses. **No Secrets, no ConfigMaps, no `pods/exec`, no write verbs.** The cluster admin then creates a short-lived token and a kubeconfig for you:
```bash
TOKEN=$(kubectl create token infrashield-assessor -n infrashield --duration=24h)
kubectl config set-cluster prod --server=https://API:6443 --certificate-authority=ca.crt --embed-certs=true --kubeconfig=infrashield-kubeconfig.yaml
kubectl config set-credentials infrashield --token="$TOKEN" --kubeconfig=infrashield-kubeconfig.yaml
kubectl config set-context infrashield --cluster=prod --user=infrashield --kubeconfig=infrashield-kubeconfig.yaml
chmod 600 infrashield-kubeconfig.yaml
```
On **k3s** run these on the server node as root with `k3s kubectl` (for example `sudo /usr/local/bin/k3s kubectl ...`). The API address is `https://<server IP>:6443`, and the CA is the `certificate-authority-data` line in `/etc/rancher/k3s/k3s.yaml`, which you can copy into the kubeconfig as it is. For **RKE2** use `/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml`. For a longer-lived scan token use, for example, `--duration=8760h` (one year), and rotate it by creating a new one. Then upload the file on **Add Kubernetes**, press **Scan this cluster**, and on the cluster page press **Scan container images**.

Keep that file on the operator machine only (it holds the token). InfraShield **rejects** kubeconfigs that use `exec` credential plugins or `insecure-skip-tls-verify`.

## 4. Import the inventory (operator machine)

Supported: YAML/JSON, CSV, and loosely structured TXT. (XLSX is not yet supported.)

`servers.yaml`:
```yaml
assets:
  - id: web-prod-01
    name: Production Web Server
    host: 10.10.10.11
    port: 22
    username: infrashield
    auth: key                 # key | cert | agent
    key_path: .infrashield/keys/id_ed25519
    environment: production
    groups: [web, production]
```
For `auth: cert` also set `cert_path`. For `auth: agent`, no key file is needed.

Kubernetes clusters go in the same file (path to a kubeconfig only; credentials are never stored in the inventory):
```yaml
clusters:
  - id: rke2-prod
    kubeconfig: /secure/path/infrashield-kubeconfig.yaml
    context: infrashield        # optional
    environment: production
    groups: [production]
```

```bash
uv run infrashield inventory import --file servers.yaml
uv run infrashield inventory list
```

Rules of import:
- **Password authentication is rejected.** A record asking for it is refused with a message, and password columns/values are never stored.
- Hosts starting with `-` or containing spaces are rejected (blocks SSH option injection).
- Duplicate ids are skipped with a warning. Re-importing keeps already pinned host keys.
- Exit code 1 if any record was rejected.

CSV headers are mapped flexibly (`IP`, `Address`, `User`, `SSH Port`, `Auth`, `Group`, ...). TXT blocks look like:
```
Database Server
Host: db.internal.example
User: infrashield
SSH Port: 2222
Authentication: SSH Key
```

## 5. Pin host keys (operator machine, once per server)

InfraShield never auto-accepts a host key.

```bash
uv run infrashield trust web-prod-01 --fingerprint SHA256:AbC...   # fingerprint the client sent you
# or interactively: uv run infrashield trust web-prod-01
```

It fetches the key the server offers, compares it with the fingerprint you were given, and pins it only on a match. If a server's key later changes, connections fail until you re-verify and run `trust` again (a warning is shown).

## 6. Check connectivity

```bash
uv run infrashield inventory validate            # all assets
uv run infrashield inventory validate --group web
```
Exit code 0 if all connect, 2 otherwise. Unpinned hosts fail with "host key not pinned".

## 7. Scan

```bash
uv run infrashield scan --group production
uv run infrashield scan --group production --tools lynis,trivy
```

- Read-only; up to 10 hosts at a time; bounded timeouts.
- `--tools lynis,trivy` runs those tools **only if already installed** on the host (InfraShield never installs anything). Missing tools show as a "coverage unavailable" finding. Trivy needs its vulnerability database on the host (or an internal mirror).
- Exit codes: `0` clean, `1` failed checks found, `2` incomplete (unreachable host or check errors).
- Unreachable hosts and failed collections are recorded as unknown, never as compliant.

```bash
uv run infrashield findings --scan 1                 # FAIL findings, worst first
uv run infrashield findings --scan 1 --status ERROR  # or NOT_TESTED, PASS, ...
uv run infrashield rules                             # list all 178 rules
```

## 8. Report

```bash
uv run infrashield report --scan 1 --out report.html
```
One self-contained HTML file (works offline, dark-mode aware): executive summary, coverage, severity bars, priority findings, unreachable hosts, per-host details with redacted evidence, and scope/limitations. All scanner data is HTML-escaped. Not yet available: PDF, CSV, SARIF.

## 8b. Export (CSV / PDF)

```bash
uv run infrashield export --scan 1 --format csv --out findings.csv
uv run infrashield export --scan 1 --format pdf --out report.pdf       # failed checks + unreachable hosts
uv run infrashield compare --from 1 --to 2 --csv diff.csv              # adds category + note columns
```
CSV cells starting with `=`, `+`, `-`, `@` are prefixed with `'` so spreadsheets never execute them. Exports carry summary fields only (no raw evidence).

## 8c. Scheduled scans

There is no daemon. Schedules live in the database; a cron/systemd timer on the operator machine asks "what is due?" every 15 minutes.

```bash
uv run infrashield schedule add nightly-prod --daily-at 02:00 --tz Asia/Kolkata --group prod
uv run infrashield schedule add weekly-all --every-hours 168
uv run infrashield schedule list            # also: enable / disable / remove NAME
uv run infrashield schedule crontab         # prints the crontab line to paste into `crontab -e`
uv run infrashield schedule run-due         # what the timer runs; safe to run by hand
```
Each run writes `scan-N.html`, `scan-N.csv` and, against that schedule's previous scan, `compare-A-N.html/.csv` into `--out-dir` (default `.infrashield/scheduled`). A missed slot runs once, not repeatedly; overlapping runs are blocked by a lock file. `run-due` exits 0 clean or nothing due, 1 new failures, 2 incomplete/error, so your timer or monitoring can alert on it. Runs use the same read-only assessment account; a scan that fails is recorded in `schedule list` and the audit log. Nothing is sent anywhere: wire alerting to the exit code or the report folder yourself.

## 9. Compare two scans

```bash
uv run infrashield scans                                  # list scan ids
uv run infrashield compare --from 1 --to 2 [--json diff.json]
```
Shows what is **new**, **resolved**, **persistent**, **unknown** and where **coverage was lost**. A finding is only "resolved" with proof: a PASS in the second scan, or (for Lynis/Trivy findings) the same tool demonstrably ran and no longer reports it. Errors, untested rules, missing tools and unreachable hosts are reported as *unknown*, never as fixed. Only hosts reachable in both scans are compared; the rest are listed as "not compared". Exit codes: `0` nothing new, `1` new failures, `2` comparison incomplete (unknown or lost coverage, nothing new). Findings are matched on asset + rule + component, so a package upgrade that changes a CVE's package version shows as unknown for the old entry. Scans made before this feature don't record which tools ran, so adapter findings from them compare as unknown.

Add `--html compare.html` for a standalone, shareable comparison page (summary cards, then New / Resolved / Persistent / Unknown / Coverage-lost tables).

### Fixing in the web UI

**Approving**
- **Who approves.** By default an admin can approve their own fixes. Start the UI with `infrashield ui serve --four-eyes` (or set `INFRASHIELD_FOUR_EYES=1`) to require a second admin. The pages and the startup message say which mode is on.
- **No approvals by default.** Admins never see approval requests: fixes are applied with **Fix now**. Fixes saved for later are listed on **Fixes** and the **Overview** as *Fixes not applied yet*, each with an **Open** button that leads to **Fix now**.
- **With `--four-eyes`** the same lists are called **Action needed** and show *Waiting for your approval*, *Waiting for another admin* or *Approved: ready to apply*. The side menu then shows a count, for example **Fixes (2)**. Viewers never see these lists.

**Choosing what to fix**
- **Leave items out.** On the fix preview every change has an **Include** tick box. Untick what you do not want, then press **Fix now** (or **Save as a plan for later**). A plan is locked to its exact contents once created. To change it, cancel it and create a new one.
- **Cancel.** **Cancel this plan** removes a plan that has not run yet from *Action needed*. Nothing is changed on any server. Kubernetes requests have **Reject** for the same purpose.

**Applying**
- **Fix now** (on the fix preview and on a cluster's Fix page) creates the plan, approves it as you, applies it and rescans, all in one job with one live console. With `--four-eyes` it becomes *Save for approval* instead.
- **Approve and apply now** approves the plan and starts it at once, outside any maintenance window. This override is recorded in the audit log.
- **Approve only** changes nothing. Use it, then the *Apply* step, when you want a dry run, a maintenance window or a canary host.
- **Fix access on servers.** A server must have fix access turned on (`sh infrashield-onboard.sh enable-remediation`) before a real apply, and should have it turned off afterwards (`disable-remediation`). If it is off, the console says so and gives the command.

**Live console**
- Every scan, fix, rollback and Kubernetes apply opens a job page with a progress bar and a live console.
- The job ends as **failed**, with `PROBLEM` lines and a red box, when any of these happens:
  - a host is unreachable;
  - a container image cannot be scanned;
  - a change fails or is rolled back;
  - the cluster refuses a change (for example 403 Forbidden because the fix kubeconfig is read-only).
- The red box lists each problem in plain words and, under **What to do**, the next step: for example *turn on fix access with `enable-remediation`* for a server, or *upload a kubeconfig that can edit the cluster* under **Fix access** for a cluster. Nothing is changed when a change is refused.
- Kubernetes **Fix now** / **Apply now** always opens a console. If something is missing, such as write access, the console and the red box say what to do.
- **Pressing Fix now with nothing ticked** changes nothing; the message *Nothing was applied: no fix is ticked* appears right next to the button. On a cluster's Fix page the **safe** fixes are ticked for you.

**After applying**
- **Rescan.** After a real apply, InfraShield scans the changed hosts or cluster again in the same job and opens the new results.
- **Older scans.** An older scan page shows a red box, *"This is an older scan"*, with a link to the newest scan of each host or cluster. Fixes applied since then are not shown on the old page.
- **What stays open.**
  - Application and container-image vulnerabilities go away only after the software or image is updated.
  - Checks marked *manual* need a person.
  - Kubernetes Pod Security labels put in *warn/audit only* mode stay open until the listed pods are fixed.

## 10. Hardening (opt-in, separate access)

Assessment stays read-only. Fixing uses a **second account and key** (`infrashield-fix`) that exists only while you enable it.

```bash
# operator machine: second key, then onboarding script with remediation support
ssh-keygen -t ed25519 -f .infrashield/keys/fix_ed25519 -N ""
uv run infrashield onboard script --fix-pubkey .infrashield/keys/fix_ed25519.pub > onboard.sh
# client server (as root), only when a change window is approved:
sh onboard.sh enable-remediation        # later: sh onboard.sh disable-remediation
```
Set `fix_key_path` per asset in the inventory, then:

```bash
uv run infrashield harden plan --scan SCAN-001 --as alice [--group prod --max-impact medium]
uv run infrashield harden show PLAN-001
uv run infrashield harden approve PLAN-001 --as bob          # CLI keeps four-eyes: the creator cannot approve
uv run infrashield harden apply PLAN-001 --hash <hash> --window 22:00-06:00 --tz Asia/Kolkata --dry-run
uv run infrashield harden apply PLAN-001 --hash <hash> --window 22:00-06:00 --tz Asia/Kolkata
uv run infrashield harden status PLAN-001
uv run infrashield harden rollback PLAN-001 [--asset web-prod-01]   # needs remediation re-enabled
```
How it works: 51 rules have a fix (27 sysctl, 12 sshd options, 12 file permissions; low impact by default, `--max-impact medium` adds rp_filter/ptrace/bpf/kexec). Fixes are typed actions run by one root-owned helper (`/usr/local/libexec/infrashield/apply`) with a baked-in exact-line allowlist, so the fix account can do nothing else (no Ansible: it would need broad sudo). Per host: re-check the finding, validate everything, back up, apply all-or-nothing, open fresh sessions for both accounts, re-assess, and roll back on any doubt. A canary host goes first alone, then batches; the first failure halts the rollout. Plans are hash-pinned, approved (by a second person in the CLI and with `ui serve --four-eyes`), valid 24h, and tied to the pinned host key.

Limits: not auto-fixed: PermitRootLogin, PasswordAuthentication, forwarding, firewall, packages, accounts, Kubernetes, glob SSH host-key perms. Approval identity is the local OS user (audit, not strong authentication). The helper has been used on a real Rocky Linux 9 host running k3s (sysctl, sshd and file-permission fixes, verified by a rescan); test it on one host before a fleet.

## 10b. Kubernetes fixes (safe by design)

Open **Fix…** next to a cluster in the web UI (`/clusters/<id>/fix`). Each finding is analysed against the live cluster and
given a verdict: **safe** (nothing running depends on it), **needs your OK** (could affect an app; risk explained) or
**blocked** (likely to break something; never applied, a suggestion is shown). Implemented fixes: Pod Security labels,
default ServiceAccount token auto-mount, removal of anonymous bindings, `allowPrivilegeEscalation=false` on Deployments,
StatefulSets and DaemonSets. Everything else (NetworkPolicy, privileged pods, host namespaces, RBAC wildcards, upgrades ...)
is advice only.

Request modes: *ask for each fix*, *apply all safe fixes automatically*, *apply everything allowed* (needs a tick; blocked
fixes are never applied). Before each change the cluster is re-read, validated with a server-side dry run, applied, checked
(API reachable, rollout healthy) and reverted automatically on failure. Every change stores its previous state and can be
undone from the same page. Applying needs write access, set under *Fix access*: either press **Use the same kubeconfig for fixes**
(when you added the cluster with an admin kubeconfig; quickest) or upload a separate, narrow write kubeconfig (safer).
The kubeconfig a cluster is added with is otherwise only used for scanning, so even an admin one is ignored for fixes
until you choose one of these. An admin *requests* the fixes and approves them (with `--four-eyes`, a **different admin** must approve) (valid 24 hours, pinned to the exact list by hash), then an admin applies. Nothing is changed at request time. Not covered: CLI access.

## 10c. One-command setup (enrollment)

In the web UI open **One-command setup** (`/enroll`), enter the address by which the target can reach InfraShield (https; plain
http only for localhost) and generate a script. Run it as root on the server:

```bash
sh infrashield-setup.sh detect    # shows what it found, changes nothing
sudo sh infrashield-setup.sh      # shows the plan, asks, then does it (-y to skip the question)
```

It detects a Linux host and, if present, a k3s / RKE2 / kubeadm control plane. It installs the read-only SSH access (same as the
onboarding script), creates the read-only Kubernetes service account with a time-limited token (30 days; set
`INFRASHIELD_K8S_TOKEN_HOURS`), and registers the host and cluster through `POST /api/enroll`.

Security: the token is one-time, expires (default 60 min), is stored only as a hash and is shown once. The server connects back to
the address and only pins a host key that the host itself reported; a mismatch refuses the enrollment and keeps the token. If the
server cannot reach the host, the reported key is pinned and flagged unverified. Bad tokens are throttled and audited. The script
sends no passwords and creates no remediation (write) access. Behind a reverse proxy start the UI with `--allow-host your.domain`.
Set `INFRASHIELD_ADDRESS` when the auto-detected address is not the one InfraShield should use, `INFRASHIELD_CACERT` for a private CA.

Offline enrollment: if the target cannot reach InfraShield (for example `AllowTcpForwarding no` blocks tunnels and there is no route),
run the script with `INFRASHIELD_BUNDLE=/tmp/bundle.json`. It does everything except the HTTP call and writes the data to that
file (mode 0600, holds the read-only Kubernetes token). Copy it to a machine that can reach InfraShield and submit it with the
script's one-time token: `curl -H 'Authorization: Bearer <token>' --data-binary @bundle.json https://shield/api/enroll`; then delete the file.

### Scan tools: brought in for the scan, removed afterwards

You do not need to install Trivy. When a scan needs it, the helper on the server does this:

1. Downloads a pinned Trivy release (v0.77.0) from github.com into a private temporary folder under `/var/tmp`.
2. Checks the download against a SHA-256 checksum that is built into InfraShield. If the checksum does not match, the scan stops.
3. Runs the scan.
4. Deletes the folder, both the program and its vulnerability database, even if the scan fails.

The server needs outbound HTTPS to github.com and ghcr.io. Nothing stays installed.

**Lynis, on every host scan.** Each **Scan this host** in the dashboard also runs a [Lynis](https://cisofy.com/lynis/) security audit (CISOfy). Lynis supports Linux, macOS, FreeBSD, OpenBSD, NetBSD, Solaris and AIX; on other systems the scan says it was skipped. If Lynis is already installed, InfraShield uses it. Otherwise it brings in Lynis the same way as Trivy:

1. Downloads the pinned official release (3.1.7) from `downloads.cisofy.com` into a private temporary folder.
2. Checks it against the built-in SHA-256 checksum.
3. Runs a read-only `lynis audit system`.
4. Deletes the folder.

Results show in the scan:
- each Lynis **warning** (medium) and **suggestion** (low), as `LYNIS-<test id>`;
- the **hardening index**, for example 75/100, in the console and as `LYNIS-INDEX`.

The server needs outbound HTTPS to downloads.cisofy.com. Servers onboarded with the `infrashield` account need the onboarding script run again to get the new `run-lynis` helper; a sudo account such as `rocky` works straight away.

**CIS Benchmark for Linux (OpenSCAP).** On a host page, press **Open CIS Linux**, choose a profile and press **Run CIS benchmark**.

- **Profiles:** Server Level 1 (default), Server Level 2, Workstation Level 1, Workstation Level 2.
- **What it does:** a read-only `oscap xccdf eval` with the [SCAP Security Guide](https://github.com/ComplianceAsCode/content) content for that distribution, for example `ssg-rl9` on Rocky 9. It never uses `--remediate`.
- **Packages:** if `openscap-scanner` or `scap-security-guide` is missing, they are installed from the system's own repositories for the run and removed again afterwards.
- **Supported:** RHEL, Rocky, AlmaLinux, CentOS Stream and Oracle Linux (8 and 9). Other systems show the reason it did not run.
- **Time:** about 3–8 minutes per server.
- **Results page:** pass rate, results per CIS section, the trend over runs, and every failing item with its **CIS item number**, severity and SCAP rule.
- **Fixes:** many failing items are also InfraShield rules with an automatic fix. Others, such as partitions, AIDE, audit rules and password policy, are changes for a person to plan and test.

Notes:
- OpenSCAP checks that settings are written in the expected configuration files. InfraShield checks the value in effect. So the two can disagree, for example on a sysctl that is set at runtime but not in a file.
- OpenSCAP does not know about Kubernetes: on a node it reports IP forwarding as failing, which Kubernetes needs.

**Lynis and CIS.** Lynis is a general hardening audit. It is **not** a CIS Benchmark scanner: its tests overlap with many CIS items (SSH, sysctl, permissions, accounts, logging), but it does not report CIS item numbers or CIS pass or fail. For CIS on Linux, use the OpenSCAP page above; for CIS on Kubernetes, kube-bench. InfraShield's own rules also follow CIS-style checks.

**Optional permanent install, for faster scans.** A permanent install skips the download each time. Use any one of these:

- Answer yes to the setup prompt.
- Run unattended: `INFRASHIELD_TOOLS=trivy sudo -E sh setup.sh -y`.
- Tick the box on the **One-command setup** page.

If Trivy is installed, InfraShield uses it. To remove the permanent install again, run `sudo sh infrashield-onboard.sh remove-tools`. This removes the packages, the repository files and the cache.

**Container images in Kubernetes.** On a cluster page, press **Scan container images**. InfraShield connects to each of the cluster's nodes that is added as a host (matched by node IP or name) and runs the fixed `run-trivy-images` helper there. The helper lists the node's images with `crictl` and scans each one from the node's containerd, so no registry credentials are needed. If containerd no longer holds an image's layers, it reads that image from its public registry. Results show per image (with CVEs, filter and skip) and per pod. Nodes onboarded before this feature need the onboarding script re-run to get the new helper.

### CIS Kubernetes Benchmark (kube-bench)

InfraShield checks Kubernetes nodes against the **CIS Kubernetes Benchmark** with [kube-bench](https://github.com/aquasecurity/kube-bench) from Aqua Security. Like Trivy, it is brought in for the run and removed afterwards.

**Run it.** Open a cluster page and press **Open CIS benchmark**, or open a node's host page and press **CIS benchmark**. Then press **Run CIS benchmark**. It runs on every node of the cluster that is added as a host. A live console shows progress. It takes about 1–3 minutes per node.

**What happens on the node** (the `run-kube-bench` helper, read-only):
1. Downloads an official kube-bench release from github.com into a private folder under `/var/tmp`, and checks it against its SHA-256 checksum. A mismatch stops the run.
2. Picks the benchmark from kube-bench's own version table: the newest one for the node's distribution and Kubernetes version. For example, k3s 1.34 gets `k3s-cis-1.11` and RKE2 1.31 gets `rke2-cis-1.9`. Plain Kubernetes uses kube-bench's own detection.
3. On k3s and RKE2, reads the service journal once (the checks would otherwise read a multi-GB journal dozens of times).
4. Runs `kube-bench run --json` and deletes the folder, even if the run fails.

**Accounts.** Servers onboarded before this feature need the onboarding script run again (`install`) to get the `run-kube-bench` helper. A host that logs in with an existing sudo account (for example `rocky`) runs the same script directly, without the helper.

**Results** (cluster page → *CIS results*, or `/hosts/<id>/cis`):
- a donut with the share of automated checks that pass, and totals for **Pass**, **Fail**, **Manual review** and **Not applicable**;
- a stacked bar per CIS section (1.1 control-plane files, 1.2 API server, 4.2 kubelet, 5.x policies …);
- a trend of the pass rate over past runs;
- every failing check with what was found and the CIS remediation text.

**Engine-aware results and fixes.** The same CIS advice can be wrong, or harmful, on another Kubernetes engine. Before kube-bench runs, the helper records the node's engine facts: k3s, RKE2, kubeadm, MicroK8s or unknown/managed, its version, control plane or worker, the datastore (etcd, SQLite, dqlite or external), listening ports and the kubelet's start flags. InfraShield then:
- **Re-checks results that do not fit the engine**, and lists them under *Adjusted for this engine* with the reason. kube-bench's own verdict is kept in the text. Examples:
  - etcd checks on a k3s server with SQLite or an external datastore become *not applicable*;
  - the kubelet read-only-port check becomes *pass* when nothing listens on 10255;
  - control-plane checks on a worker become *not applicable*.
- **Writes each fix for that engine:**
  - **k3s / RKE2:** `kube-apiserver-arg` / `kubelet-arg` in `/etc/rancher/<engine>/config.yaml`, with a warning not to add a second key. Then `systemctl restart k3s` / `k3s-agent` / `rke2-server`.
  - **kubeadm:** the static-pod manifest *and* the ClusterConfiguration `extraArgs`, so `kubeadm upgrade` does not undo it.
  - **MicroK8s:** `/var/snap/microk8s/current/args/<component>`.
  - **Managed control planes:** use the provider's settings.
  - **Control-plane settings on a k3s agent:** make the change on the k3s server node.
- **Rates every fix:**
  - **safe**, for example `--profiling=false`;
  - **needs your OK**, with what it can break: `anonymous-auth=false` breaks unauthenticated health checks, `service-account-extend-token-expiration=false` breaks old tokens, `read-only-port=0` breaks old metrics scrapers;
  - **blocked**, for example `protect-kernel-defaults=true`, which stops the kubelet unless the kernel sysctls are set first.

**Fix now (CIS).** On the CIS page, tick the failing checks to fix and press **Fix now**. *Safe* fixes are ticked already. *Needs your OK* fixes also need the box *I have read What it can affect*. On **k3s, RKE2 and MicroK8s**, InfraShield then, for each node, over SSH with the host's sudo account:
1. checks the engine and the API are healthy, and changes nothing if they are not;
2. backs up the file to `/var/lib/infrashield/cis-backup-<time>/`;
3. adds the setting the engine's own way: one line in the existing `kube-apiserver-arg:` / `kubelet-arg:` list of `config.yaml`, never a second key, or the MicroK8s args file;
4. restarts the engine **once**, waits up to 3 minutes for it to be healthy, and checks the flag is in use;
5. if it does not come back healthy, **puts the backup back and restarts again by itself**;
6. runs the CIS benchmark again, so the page shows the new result.

Every step is shown in the live console and recorded in the audit log. Some fixes are never applied automatically; their steps are shown instead:
- *blocked* fixes;
- fixes whose value the benchmark leaves to you;
- kubeadm and managed clusters.

The node's SSH username must be an account with passwordless sudo, for example `rocky`. The narrow `infrashield-fix` account cannot make CIS fixes.

InfraShield never applies CIS fixes itself. A person makes the change, then runs the benchmark again.

*Manual* checks are ones the benchmark says a person must review; they are not failures. Results are show-only: nothing is changed. Each check is also saved as a finding (`KB-<number>`) in the scan, so it appears in scan results, exports and comparisons.

**Updates: new kube-bench and CIS versions.** New CIS benchmarks (for new Kubernetes, k3s and RKE2 versions) come with new kube-bench releases. On **Admin → Scan tools**, press **Check for updates**:
- InfraShield asks GitHub for the latest release and reads its published checksums.
- It downloads the archive once to verify the checksum and lists the benchmark sets it contains.
- If a newer version exists, press **Use kube-bench X.Y.Z**. Nodes download and verify that release at the next run.
- **Go back to built-in** returns to the version shipped with InfraShield (0.17.0).

Each choice is recorded in the audit log. The dashboard machine needs HTTPS access to api.github.com and github.com for the check.

## Updating InfraShield (and starting clean)

If a change does not show up in an environment, that environment is almost always still running older code. There are three likely reasons:

1. **The code there was not updated.** That machine needs `git pull`.
2. **The dashboard was not restarted.** A running `ui serve` keeps the code it started with, even after `git pull`.
3. **The helpers on the servers are old.** Some features live in small scripts that setup installs on each server, for example the temporary Trivy download and the container-image scan. Pulling and restarting the dashboard does not update them.

**Update (keeps all hosts, scans and users):**

```bash
cd /path/to/infrashield
git pull origin main
git log --oneline -1          # compare with the latest commit on GitHub; the version in pyproject.toml does not change
uv sync
```

Then stop the running `ui serve` (Ctrl+C, or end the process) and start it again with the same options as before, for example:

```bash
uv run infrashield ui serve --host 0.0.0.0 --port 8800 --tls-self-signed
```

On startup it should print a line starting with *"Fix approval:"*. If that line is missing, the old code is still running.

**Update the helpers on each server:** in the dashboard, open **One-command setup**, generate the script again and run it on each server. It replaces the helpers and changes nothing else. Until then, those servers keep the old behaviour.

**Start completely clean (empty, like a new install):** all data lives in `.infrashield/` next to where you run the commands, unless you use `--db` or `INFRASHIELD_DB`. Stop the dashboard, then move the folder aside rather than deleting it:

```bash
mv .infrashield .infrashield.old-$(date +%Y%m%d)
uv run infrashield ui add-user admin      # first admin; prints a sign-in token
uv run infrashield ui serve ...           # same options as before
```

A clean start also means new SSH keys. Every host and cluster has to be added again, and setup run on each server again. To keep your data, just update and restart.

## Typical first run, end to end

```bash
uv run infrashield keygen
uv run infrashield onboard script --pubkey .infrashield/keys/id_ed25519.pub --source <your-ip> --out onboard.sh
# send onboard.sh to the client; they run: sh onboard.sh install, and send you the fingerprints
uv run infrashield inventory import --file servers.yaml
uv run infrashield trust web-prod-01 --fingerprint SHA256:...
uv run infrashield inventory validate
uv run infrashield scan --group production --tools lynis,trivy
uv run infrashield report --scan 1 --out report.html
```

## What it checks (178 rules)

**Fewer false alarms on Kubernetes and firewalled servers:**
- **Kubernetes nodes:** on k3s, RKE2 and kubelet nodes, IP forwarding (NET-001) and the kubelet and etcd ports (NET-013) are marked *not applicable*, because Kubernetes needs them.
- **firewalld:** a port that listens on all addresses passes when firewalld does not let it in from outside. InfraShield reads every active zone except `trusted` and the internal docker or pod bridges, plus each zone's rich rules. Rules that only allow private networks such as the pod network count as blocked. If a zone accepts everything, or a rich rule cannot be read, the check stays failed.
- **Unowned files (FIL-011):** container-runtime folders are skipped: `/var/lib/rancher`, `/var/lib/kubelet`, `/var/lib/containerd`, `/var/lib/docker` and `/var/log/pods`. `grub2-set-bootflag` is a standard SUID file on RHEL.
- **Security updates (PKG-001):** only packages that can actually be updated are counted (`dnf check-update --security`). Advisories for module streams or versions that are not installed are no longer counted.

SSH daemon settings and crypto, network sysctl hardening, exposed risky ports, kernel hardening, file permissions (shadow, sudoers, SSH host keys, cron, Docker socket), world-writable/unowned/unexpected-SUID files, account hygiene (UID 0, empty/duplicate/legacy entries, login.defs, PAM quality and lockout), services (time sync, auditd, firewall, logging, AppArmor/SELinux, auto-updates), mount options, pending security updates, reboot pending, and OS end-of-support.

**Kubernetes and RKE2 (54 rules)** come in two kinds:
- **Node-level (34 rules, over SSH)**, applied only on hosts where the role is detected (`kubelet`, `k8s-control-plane` = kube-apiserver process, `etcd`, `rke2`). They read the process arguments of kubelet, kube-apiserver, controller-manager, scheduler and etcd, plus RKE2 file permissions, the RKE2 config (profile) and the kernel settings RKE2's CIS profile expects. When a flag is not on the command line (it may come from a config file) the result is `NOT_TESTED`, not a failure, except where the Kubernetes default is known to be unsafe. etcd rules in particular are usually `NOT_TESTED` on RKE2 because it uses a config file. Plain-Linux rules that clash with Kubernetes (IP forwarding, kubelet/etcd ports) are automatically not applicable on Kubernetes nodes.
- **Cluster-level (20 rules, over the Kubernetes API)**, run when a `clusters:` entry is in the inventory (`scan` includes clusters automatically, filtered by `--group`): cluster-admin and wildcard RBAC, Secret readers, anonymous access, default service accounts, NetworkPolicy and Pod Security coverage, privileged / host-namespace / hostPath / root / escalation / dangerous-capability / mutable-tag workloads, NodePort services, ingress TLS, and Kubernetes version support. System namespaces (`kube-system`, `kube-public`, `kube-node-lease`) are excluded from workload rules. Several rules are labelled *review*: they list things a human must judge (for example Rancher-created roles or intended cluster-admin users), not automatic defects. The version table in CLU-020 is maintained by hand.
- K3s and managed control planes (EKS, GKE, AKS) are not covered at node level. Pod Security is judged by namespace labels unless the API server has a cluster-wide admission config.

**NGINX (12 rules) and HAProxy (11 rules)** run only on hosts where the service is detected (`nginx` / `haproxy` found on the host); on other hosts they show as not applicable and are hidden from the report's host tables and left out of the coverage percentage. NGINX checks read the effective config (`nginx -T`): version disclosure, deprecated TLS protocols, directory listing, HSTS and security headers, rate/connection limits, worker user, keep-alive, session tickets, config file permissions. HAProxy checks read `haproxy.cfg`: chroot, non-root user, minimum TLS version, unauthenticated or default-credential stats page, logging, timeouts, maxconn, HSTS, DH parameter size, file permissions, HTTP-to-HTTPS redirect. Limits: header rules look for the directive anywhere in the config and do not model NGINX `add_header` inheritance or per-frontend HAProxy scoping; HAProxy is read from the default path only; TLS cipher and certificate checks are left to testssl.sh (not integrated yet). Re-run `onboard script` and have clients re-run `onboard.sh install` to get the newer helpers; without them these rules report `ERROR`, not a pass.

Rule results: `PASS`, `FAIL`, `ERROR` (collection failed), `NOT_APPLICABLE`, `NOT_TESTED` (no evidence). Anything not `PASS` or `FAIL` is unknown, not compliant.

Rules live in `src/infrashield/policies/*.yml`. Most new rules need only YAML using the generic checks in `engine.py`. **YAML gotcha:** quote `"no"`/`"yes"` values (YAML reads bare `no` as false).

Known noise: IP forwarding and kubelet/etcd port rules fire on legitimate Kubernetes nodes; the SUID allowlist, `/tmp` mount and PAM rules can need tuning; the OS end-of-support table (PKG-010) is maintained by hand and ignores paid extended support. Review it quarterly.

## Security notes

- Passwordless only: no password is ever accepted, stored or logged.
- Evidence is redacted (keys, password-like values, hashes) before it is stored.
- Commands run on targets are fixed strings; nothing from the inventory is interpolated into them.
- Keep `.infrashield/` private (it is git-ignored): it holds the private key and scan data.
- Only assess systems you are authorised to assess. This is a configuration assessment, not a penetration test or compliance certification.

## Not built yet

XLSX import and SARIF export. Hardening, the web dashboard, PDF/CSV export and scheduled scans are built (sections above). See `InfraShield_Master_Architecture_and_Development_Plan.md` for the full design.

## Project layout

```
src/infrashield/
  cli.py            commands            inventory.py   import/parsing
  connectivity.py   SSH + host pinning  collectors.py  read-only fact commands
  engine.py         rule engine         policies/      YAML rules
  adapters.py       Lynis, Trivy        scan.py        scan runner
  report.py + templates/   HTML report  onboarding.py  client script + k8s RBAC
  store.py          SQLite              redact.py      secret redaction
  k8s.py            Kubernetes API collection, kubeconfig checks
  compare.py        scan comparison
tests/              129 tests
```
