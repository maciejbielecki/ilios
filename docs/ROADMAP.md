# Roadmap

What is planned for the next release. Nothing here exists yet unless a line
says so; what does exist is listed in [VERIFIED_FEATURES.md](VERIFIED_FEATURES.md).

## 0.2.0

### Vulnerability management

Today the server matches OSV advisories against each agent's software
inventory (dpkg and rpm packages on Linux, installed programs from the
registry on Windows) and keeps findings up to date as packages change.
Advisories arrive when an administrator imports them or switches the
synchronisation on.

1. **Optional advisory synchronisation.** Implemented on the server: a
   scheduled download of OSV data, off by default, per ecosystem, from the
   public OSV storage or an internal mirror
   ([ADMIN_GUIDE](admin/ADMIN_GUIDE.md), section 5.9), with its page in the web
   UI. A download from the public storage has not been tried yet.

2. **Project dependencies.** An agent module that reads lock files
   (`Cargo.lock`, `package-lock.json`, `requirements.txt` and similar) in
   directories the administrator lists, and reports them as inventory with
   their ecosystem. The server-side matching already understands npm, PyPI
   and crates.io; no module feeds it yet. Findings need to name the project
   and the lock file, not only the host.

3. **Windows software.** OSV has almost no entries for Windows programs, so
   registry inventory rarely matches anything. This needs a second source
   (NVD, with CPE product identifiers) and a mapping from registry names to
   products. The mapping is unreliable by nature: findings from it must be
   marked as name-based, and the administrator must be able to correct or
   pin a mapping. This is the largest of the three.

### Host health and capacity

Today `agent.metrics` samples every 60 seconds: CPU, memory, swap, disk usage
and I/O per mount, network rates and errors per interface, process count,
uptime, and load average on Linux, with optional thresholds that raise
`performance_anomaly`. `agent.healthcheck` runs HTTP, TCP and process checks
and records response times against a rolling baseline. The agent page charts
CPU, memory, disk usage and network throughput.

4. **More of the machine.**
   * Disk health: SMART attributes and NVMe health (wear, reallocated
     sectors, media errors, temperature) and RAID or pool state, with a
     warning before a disk fails, not only when it is full.
   * GPU, where there is one: utilisation, memory, temperature.
   * Temperatures and fan state where the platform exposes them.
   * The processes that use the most CPU, memory and disk I/O at the time of
     a sample, so that a spike can be traced to its cause.
   * File-system inode usage on Linux.

5. **Seeing it.** Charts for everything that is already collected but not
   shown (swap, disk I/O, per-interface errors, load, health-check response
   times), a fleet view of capacity, and metric rules beyond fixed
   thresholds: rate of change ("disk fills in 3 days") and deviation from
   the machine's own baseline.

Each new capability reports `supported`, `limited` or `unavailable` per
machine, like the existing modules: SMART needs privileges and a physical
disk, a virtual machine has neither GPU nor fans.

## Known gaps carried over

See "Not verified" and "Not implemented" in
[VERIFIED_FEATURES.md](VERIFIED_FEATURES.md): the pages of the Windows setup wizards,
kernel ETW tracing, eBPF sensors, detection of a truncated audit-log tail,
code signing of the Windows binaries.
