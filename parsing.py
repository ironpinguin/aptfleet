"""Parsing of the remote output (pure functions, no I/O)."""
from __future__ import annotations

import datetime
import re
from dataclasses import dataclass, field

SECTION_RE = re.compile(r"^===SECTION (?P<name>.+)===$")
END_MARKER = "===END==="
# The bracket part is matched locale-independently ("upgradable from:" / "aktualisierbar von:").
UPGRADABLE_RE = re.compile(
    r"^(?P<package>[^/\s]+)/(?P<pockets>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)"
    r"\s+\[[^:\]]*:\s*(?P<old>[^\]\s]+)\]"
)
CHANGELOG_HEADER_RE = re.compile(
    r"^(?P<source>[a-z0-9][a-z0-9.+-]*) \((?P<version>[^)\s]+)\) [^;]*;"
)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
MAX_UNCERTAIN_ENTRIES = 10


@dataclass
class Upgrade:
    package: str
    pockets: list[str]
    new_version: str
    old_version: str
    arch: str

    @property
    def is_security(self) -> bool:
        return any(pocket.endswith("-security") for pocket in self.pockets)


def split_sections(raw: str) -> dict[str, str]:
    """Splits the remote output at the ===SECTION <name>=== markers."""
    sections: dict[str, str] = {}
    current: str | None = None
    lines: list[str] = []
    for line in raw.splitlines():
        if line == END_MARKER:
            break
        match = SECTION_RE.match(line)
        if match:
            if current is not None:
                sections[current] = "\n".join(lines)
            current = match.group("name")
            lines = []
        elif current is not None:
            lines.append(line)
    if current is not None:
        sections[current] = "\n".join(lines)
    return sections


def parse_upgradable(text: str) -> tuple[list[Upgrade], list[str]]:
    upgrades: list[Upgrade] = []
    unparsed: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("Listing"):
            continue
        match = UPGRADABLE_RE.match(line)
        if not match:
            unparsed.append(line)
            continue
        upgrades.append(
            Upgrade(
                package=match["package"],
                pockets=match["pockets"].split(","),
                new_version=match["new"],
                old_version=match["old"],
                arch=match["arch"],
            )
        )
    return upgrades, unparsed


def parse_sources(text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        mapping[parts[0]] = parts[1] if len(parts) > 1 else parts[0]
    return mapping


def parse_source_versions(text: str) -> dict[str, str]:
    """Binary package → installed source version (third column, if present)."""
    return {parts[0]: parts[2] for parts in map(str.split, text.splitlines()) if len(parts) > 2}


@dataclass
class ChangelogEntry:
    version: str
    text: str


@dataclass
class PackageReport:
    upgrade: Upgrade
    source: str
    entries: list[ChangelogEntry]
    cves: list[str]
    changelog_available: bool
    changelog_uncertain: bool


@dataclass
class InstalledPackage:
    binary: str
    version: str
    source: str
    source_version: str


@dataclass
class OpenVuln:
    source: str
    binaries: list[str]  # displayed binary package = binaries[0]
    installed_version: str
    cve_id: str
    priority: str | None
    status: str
    kev: bool
    is_kernel: bool = False
    # Kernel only: "reboot" (fixed kernel installed), "update" (fixed kernel in a pending
    # update), "not_offered", "esm" or "none".
    fix_state: str = ""


@dataclass
class HostReport:
    host: str
    os_version: str | None = None
    packages: list[PackageReport] = field(default_factory=list)
    error: str | None = None
    warnings: list[str] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    codename: str | None = None
    installed: list[InstalledPackage] = field(default_factory=list)
    ubuntu_origin: set[tuple[str, str]] = field(default_factory=set)
    # Names listed in an Ubuntu package list and in no third-party one (valid for any version).
    ubuntu_names: set[str] = field(default_factory=set)
    kernel_release: str | None = None
    open_vulns: list[OpenVuln] = field(default_factory=list)
    vuln_check_problem: str | None = None
    lists_updated: int | None = None  # epoch (host clock) of the last package list update
    lists_age: int | None = None  # seconds since lists_updated

    def is_ubuntu_package(self, pkg: InstalledPackage) -> bool:
        return (pkg.binary, pkg.version) in self.ubuntu_origin or pkg.binary in self.ubuntu_names


def running_kernel_image(
    installed: list[InstalledPackage], release: str | None
) -> InstalledPackage | None:
    """Image package of the running kernel; no origin check, since Ubuntu removes old
    kernel ABI packages from the indexes."""
    if not release:
        return None
    for binary in (f"linux-image-{release}", f"linux-image-unsigned-{release}"):
        for pkg in installed:
            if pkg.binary == binary:
                return pkg
    return None


def parse_installed(text: str) -> list[InstalledPackage]:
    """Lines `<status> <binary> <version> [<source> <source_version>]`; status `ii` only."""
    result: list[InstalledPackage] = []
    seen: set[tuple[str, str]] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] != "ii":
            continue
        binary, version = parts[1], parts[2]
        source = parts[3] if len(parts) > 3 else binary
        source_version = parts[4] if len(parts) > 4 else version
        if (binary, version) in seen:
            continue
        seen.add((binary, version))
        result.append(InstalledPackage(binary, version, source, source_version))
    return result


def parse_origins(text: str) -> tuple[set[tuple[str, str]], set[str]]:
    """`<name> <version>` → exact pair; `<name> *` → name is valid for any version."""
    origins: set[tuple[str, str]] = set()
    names: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[1] == "*":
            names.add(parts[0])
        else:
            origins.add((parts[0], parts[1]))
    return origins, names


def parse_os(text: str) -> tuple[str | None, str | None]:
    lines = [line.strip() for line in text.splitlines()]
    version = lines[0] if lines and lines[0] else None
    codename = lines[1] if len(lines) > 1 and lines[1] else None
    return version, codename


def parse_lists_age(text: str) -> tuple[int | None, int | None]:
    """Newest package list timestamp and its age in seconds (host clock)."""
    now: int | None = None
    stamps: list[int] = []
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if not value.strip().isdigit():
            continue
        if key == "now":
            now = int(value)
        elif key in ("stamp", "partial", "lists"):
            stamps.append(int(value))
    if now is None or not stamps:
        return None, None
    updated = max(stamps)
    return updated, max(0, now - updated)


def format_age(seconds: int) -> str:
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    if seconds < 48 * 3600:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def _lists_state(report: HostReport) -> str:
    if report.lists_updated is None or report.lists_age is None:
        return "last updated unknown"
    when = datetime.datetime.fromtimestamp(report.lists_updated).strftime("%Y-%m-%d %H:%M")
    return f"last updated {when} ({format_age(report.lists_age)})"


def parse_changelog(text: str) -> list[ChangelogEntry]:
    entries: list[ChangelogEntry] = []
    version: str | None = None
    body: list[str] = []
    for line in text.splitlines():
        match = CHANGELOG_HEADER_RE.match(line)
        if match:
            if version is not None:
                entries.append(ChangelogEntry(version, "\n".join(body).strip("\n")))
            version = match["version"]
            body = []
        elif version is not None:
            body.append(line)
    if version is not None:
        entries.append(ChangelogEntry(version, "\n".join(body).strip("\n")))
    return entries


def new_changelog_entries(
    changelog: str, installed_version: str
) -> tuple[list[ChangelogEntry], bool]:
    """Entries newer than the installed version; second value: match uncertain."""
    entries = parse_changelog(changelog)
    for index, entry in enumerate(entries):
        if entry.version == installed_version:
            return entries[:index], False
    return entries[:MAX_UNCERTAIN_ENTRIES], True


def extract_cves(entries: list[ChangelogEntry]) -> list[str]:
    found = {cve for entry in entries for cve in CVE_RE.findall(entry.text)}
    return sorted(found, key=lambda cve: tuple(int(part) for part in cve.split("-")[1:]))


def build_host_report(host: str, raw_output: str, error: str | None = None) -> HostReport:
    if error is not None:
        return HostReport(host=host, error=error)

    sections = split_sections(raw_output)
    os_version, codename = parse_os(sections.get("os", ""))
    report = HostReport(host=host, os_version=os_version, codename=codename)
    report.installed = parse_installed(sections.get("installed", ""))
    report.ubuntu_origin, report.ubuntu_names = parse_origins(sections.get("origins", ""))
    report.kernel_release = sections.get("kernel", "").strip() or None
    if not codename:
        report.vuln_check_problem = "no Ubuntu codename"
    elif not report.installed:
        report.vuln_check_problem = "no package list"
    elif not report.ubuntu_origin and not report.ubuntu_names:
        report.vuln_check_problem = "package origin could not be determined"
    elif report.kernel_release and not running_kernel_image(
        report.installed, report.kernel_release
    ):
        release = report.kernel_release
        report.vuln_check_problem = f"kernel check not possible: no package for {release}"

    report.lists_updated, report.lists_age = parse_lists_age(sections.get("lists_age", ""))
    apt_update = sections.get("apt_update")
    if apt_update is not None:
        lines = apt_update.splitlines()
        rc_line = lines[0] if lines else ""
        if rc_line == "rc=skipped":
            report.warnings.append(
                f"Package lists not refreshed (--no-refresh), {_lists_state(report)}"
                " – updates and security info may be outdated"
            )
        elif rc_line != "rc=0":
            detail = next((line for line in lines[1:] if line.strip()), "no details")
            report.warnings.append(
                f"apt-get update failed ({rc_line or 'rc=?'}): {detail}"
                f" – using existing package lists, {_lists_state(report)}"
            )

    if "timeout" in sections:
        report.warnings.append(sections["timeout"].strip())

    upgrades, report.unparsed = parse_upgradable(sections.get("upgradable", ""))
    sources = parse_sources(sections.get("sources", ""))
    source_versions = parse_source_versions(sections.get("sources", ""))
    for upgrade in upgrades:
        source = sources.get(upgrade.package, upgrade.package)
        changelog = sections.get(f"changelog {source}", "")
        if changelog.strip():
            # Changelog headers carry the source version (e.g. grub2-signed 1.202 instead of 1.202+2.12-…).
            installed = source_versions.get(upgrade.package, upgrade.old_version)
            entries, uncertain = new_changelog_entries(changelog, installed)
            available = True
        else:
            entries, uncertain, available = [], False, False
        report.packages.append(
            PackageReport(
                upgrade=upgrade,
                source=source,
                entries=entries,
                cves=extract_cves(entries),
                changelog_available=available,
                changelog_uncertain=uncertain,
            )
        )
    return report
