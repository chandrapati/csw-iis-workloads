# Find IIS workloads with Secure Workload, contain them, and verify the remedy

![Visitors](https://visitor-badge.laobi.icu/badge?page_id=chandrapati.csw-iis-workloads&left_text=visitors)

Field reference for customers and Cisco field. This is not an official Cisco document and not an attestation. Verify every version, KB and SID against Microsoft, CISA and Talos before you act on it.

Companion to [csw-php-workloads](https://github.com/chandrapati/csw-php-workloads) and [csw-java-workloads](https://github.com/chandrapati/csw-java-workloads). Same discover-then-segment pattern, different stack.

Thanks to **Tim Roth** (YouTube: [Timothy Roth](https://www.youtube.com/@TimothyRoth)) for [Discover and Segment PHP servers with Cisco Secure Workload](https://youtu.be/OSnb8eNuJHE) and [Discover and Segment Vulnerabilities with CSW](https://youtu.be/AMrtjekxHto), and to **Jason Maynard** for the [Canadian Bacon Workload Demo Series](https://community.cisco.com/t5/network-security/canadian-bacon-cybersecurity-series-workload-demo-series/td-p/5370451). The click path here is theirs with IIS strings substituted.

---

## The event

Two separate, actively exploited IIS flaws, disclosed 8–10 December 2026. Each ships in a **different update**.

| Flaw | CVE | CVSS | Fixed by | KEV |
|---|---|---|---|---|
| NemesIIS — unauthenticated RCE in the ASP.NET dynamic compilation pipeline | CVE-2026-142748 | 9.8 | 8 Dec 2026 **.NET Framework** security update | Added 9 Dec, due 12 Dec. Known ransomware use. |
| IIS path equivalence — unauthenticated bypass of Forms-auth / URL-authorization, DoS, RCE in the worst case | CVE-2026-105519 | 8.1 | 10 Dec 2026 **Windows out-of-band** cumulative | Added 10 Dec, due 13 Dec |

NemesIIS affects .NET Framework 3.5 and 4.6.2–4.8.1. Default IIS with no custom application is in scope. ASP.NET Core and .NET 5+ are not affected.

Both KEV entries are flagged **Forensic triage required per BOD 26-04**, so federal and FCEB operators owe a triage step rather than only a patch.

**Install both updates, then fully reboot.** Microsoft states that restarting IIS or recycling application pools is not sufficient, and that a reboot is required. Both updates can be installed before a single reboot. Nothing in this repository replaces that.

---

## Identify

The agents have already reported their installed packages and their vulnerabilities. One inventory filter asks the whole estate a question, and the answer is the list you hand to the patch team.

Start at **Investigate > Vulnerabilities**, scoped to the Windows estate, and search both ids. The Workloads and Packages tabs give you the affected hosts and the package tied to each row. Then save those as filters under **Organize > Inventory Filters**:

```text
CVE = CVE-2026-142748
CVE = CVE-2026-105519
Package Info contains IIS
```

Leave **Restrict query to ownership scope** unchecked when IIS sits in more than one scope.

A CVE filter is the right instrument here because it maintains itself in both directions. A newly discovered host joins it. A patched host leaves it once the vulnerability data refreshes, every 24 hours. That means the same filter that scopes your containment policy also tells you when to remove it, without anyone maintaining a spreadsheet of hostnames.

Keep the package filter alongside it. It catches IIS hosts worth reviewing regardless of what any single CVE row says, and it is the filter you want when you are asking "where is IIS" rather than "what is unpatched."

Then ask whether those hosts are reachable from anywhere they should not be: **Investigate > Traffic**, provider set to the IIS filter, looking for internet or unknown clients on 80/443 and for the extra listen ports IIS estates collect (8080, 8443, 8172, Exchange, SharePoint, WSUS, RD Web, Citrix).

---

## Contain

Allow the approved edge, allow what the application genuinely needs, deny the rest. Full table and JSON in [examples/iis-sample-policies.json](examples/iis-sample-policies.json).

| Rank | Action | Intent |
|---|---|---|
| A1 / A2 | DENY | Malicious IPv4 to and from IIS |
| A3 / A4 | ALLOW | Jump host (RDP/WinRM/IIS Manager) and WSUS |
| A5 | DENY | Isolate Server 2012 / 2012 R2 — no Microsoft NemesIIS fix, ESU ended Oct 2026 |
| P1–P4 | ALLOW | Approved edge → IIS; IIS → SQL, AD, DNS/NTP |
| P5 / P6 | DENY | Unapproved clients inbound; IIS east-west outbound |

P3 and P4 exist so a catch-all Deny does not break domain-joined Windows. Publish and Enable enforcement are two separate approvals — do not bundle them.

### What containment does not do

An allowed front door still carries the exploit. Secure Workload enforcement is L3/L4, through WFP or WAF on Windows, and it does not parse Unicode quotes or cookieless tokens in a URL path. Segmentation reduces who can open a connection. It does not patch `System.Web.dll` or `iisutil.dll`.

---

## Fix and remediate

1. **Both updates, then a full reboot.** The 8 December .NET Framework update and the 10 December Windows out-of-band cumulative. Microsoft states that restarting IIS or recycling application pools is not sufficient, and that a reboot is required. Both updates can be installed before a single reboot.
2. **Hunt before you call the host clean** — see below. Patching an already-compromised server closes the door with the attacker inside.
3. **On exposed IIS, rotate ASP.NET machine keys after the hunt**, then restart. Patching does not evict an attacker who already took the keys. If you found a webshell or a `w3wp` child, Talos says rebuild rather than rotate.
4. **Confirm on the host** — the `System.Web.dll` file version and the KB, plus the last boot time to prove the reboot actually happened.
5. **Let the filter close the loop.** Once the vulnerability data refreshes, the patched host drops out of the CVE filter on its own. An empty filter is your evidence that the estate is remediated, and your signal to lift P5/P6 and the catch-all in a change window. Keep A1 and A2 if denying malicious IPv4 is standing policy.

`IIS-2012` never empties through a KB. Those hosts leave the filter by being rebuilt or retired.

### Hunt both, because they leave different evidence

**NemesIIS** is visible host-side. Microsoft's guidance is to look for three activities close together inside the same `w3wp.exe` process: a burst of `vbc.exe` executions, an `App_Web_default.aspx.*.dll` load, and a suspicious child process. Treat the compiler burst as the earliest signal rather than the only one, and watch `cmd.exe`, `powershell.exe` and `csc.exe` children too. On an estate that hosts only C# applications, the VB compiler running under an IIS worker is itself worth a look. A Secure Workload forensic rule can watch for exactly this.

**CVE-2026-105519** is visible only in the request path, so it belongs to your IIS, WAF, reverse-proxy and HTTPERR logs: cookieless `(X(` markers, `/..?` and `%2e%2e` traversal, `WebResource.axd` with unexpected access to protected pages. No host agent sees this. A server can pass every check on the host side and still be compromised through this one.

### IPS coverage is not symmetric

Talos published SIDs **1:67593, 1:67594, 1:67595** (Snort 3: 301786, 301787, 67593, 67594) on 9 December. Every one of those rule documents references **CVE-2026-142748 only**. No Talos SID is published for CVE-2026-105519 in the 9–10 December advisories, so enabling these is real coverage for one of the two flaws, not both. For 105519 the temporary compensating control is the WAF rule set in Microsoft's out-of-band guidance, and CISA states plainly that WAF rules do not replace patching.

---

## Contents

| Path | What it is |
|---|---|
| [docs/CSW-IIS-NemesIIS-Runbook.md](docs/CSW-IIS-NemesIIS-Runbook.md) | Full operator runbook — agent profile through patch verification, click path, forensic clause, host PowerShell checks, and numbered agent prompts |
| [examples/iis-sample-policies.json](examples/iis-sample-policies.json) | Absolute A1–A5 and application P1–P6, with quick-analysis 5-tuples. Not applied to a cluster. |

New to Secure Workload? Start with [CSW-User-Education](https://github.com/chandrapati/CSW-User-Education).

---

## Sources

[CISA alert](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching) · [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [Microsoft security blog](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) · [Microsoft OOB guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) · [MSRC CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) · [Talos NemesIIS / IIS2Bleed](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/) · [Talos rule pack 2026-12-09](https://snort.org/advisories/talos-rules-2026-12-09)
