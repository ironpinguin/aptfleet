from __future__ import annotations

import re

from cve_info import priority_rank
from debversion import compare_versions
from oval import OvalCve
from parsing import HostReport, InstalledPackage, OpenVuln, running_kernel_image

RELEVANT_PRIORITIES = {"high", "critical"}


def kernel_source_name(source: str) -> str:
    """`linux-signed` -> `linux`, `linux-signed-<rest>` -> `linux-<rest>`."""
    if source == "linux-signed":
        return "linux"
    if source.startswith("linux-signed-"):
        return "linux-" + source[len("linux-signed-"):]
    return source


def _status_for_fix(fixed: str | None) -> str:
    if fixed is None:
        return "no fix"
    if "esm" in fixed:
        return f"fix only via ESM/Pro ({fixed})"
    return f"fix {fixed} not offered"


def _is_relevant(cve: OvalCve, kev_ids: set[str]) -> bool:
    return cve.cve_id in kev_ids or cve.priority in RELEVANT_PRIORITIES


def _lowest_version(versions: list[str]) -> str:
    lowest = versions[0]
    for version in versions[1:]:
        if compare_versions(version, lowest) < 0:
            lowest = version
    return lowest


def _package_vulns(
    report: HostReport, relevant: list[OvalCve], kev_ids: set[str]
) -> list[OpenVuln]:
    groups: dict[str, list[InstalledPackage]] = {}
    for pkg in report.installed:
        if report.is_ubuntu_package(pkg):
            groups.setdefault(pkg.source, []).append(pkg)

    result: list[OpenVuln] = []
    for source, members in groups.items():
        binaries = sorted({m.binary for m in members})
        installed_version = _lowest_version([m.source_version for m in members])
        updates = [p for p in report.packages if p.source == source]
        for cve in relevant:
            if source not in cve.packages:
                continue
            fixed = cve.packages[source]
            if fixed is not None:
                if compare_versions(installed_version, fixed) >= 0:
                    continue
                if any(
                    compare_versions(p.upgrade.new_version, fixed) >= 0
                    or cve.cve_id in p.cves
                    for p in updates
                ):
                    continue
            result.append(
                OpenVuln(
                    source=source,
                    binaries=binaries,
                    installed_version=installed_version,
                    cve_id=cve.cve_id,
                    priority=cve.priority,
                    status=_status_for_fix(fixed),
                    kev=cve.cve_id in kev_ids,
                )
            )
    return result


_KERNEL_ABI = re.compile(r"(\d+)\.(\d+)\.(\d+)[-.](\d+)")


def _kernel_abi(version: str) -> tuple[int, ...] | None:
    """`6.8.0-50.51` and the meta package form `5.15.0.125.124` -> (6, 8, 0, 50)."""
    match = _KERNEL_ABI.match(version.split(":", 1)[-1])
    return tuple(int(part) for part in match.groups()) if match else None


class _NewerKernels:
    """Kernels of one flavour that the host would run after a reboot or after its updates."""

    def __init__(self, report: HostReport, name: str):
        meta = "linux-meta" + name[len("linux"):]
        self.installed = [
            p.source_version
            for p in report.installed
            if p.binary.startswith("linux-image-") and kernel_source_name(p.source) == name
        ]
        self.pending: list[str] = []
        self.pending_abis: list[tuple[int, ...]] = []
        for p in report.packages:
            if kernel_source_name(p.source) == name:
                self.pending.append(p.upgrade.new_version)
            elif p.source == meta:
                # The meta package pulls in the new image; its version only carries the ABI.
                abi = _kernel_abi(p.upgrade.new_version)
                if abi:
                    self.pending_abis.append(abi)

    def fix_state(self, fixed: str | None) -> str:
        if fixed is None:
            return "none"
        if "esm" in fixed:
            return "esm"
        if any(compare_versions(v, fixed) >= 0 for v in self.installed):
            return "reboot"
        fixed_abi = _kernel_abi(fixed)
        if any(compare_versions(v, fixed) >= 0 for v in self.pending) or (
            fixed_abi is not None and any(abi >= fixed_abi for abi in self.pending_abis)
        ):
            return "update"
        return "not_offered"


_KERNEL_STATUS = {
    "reboot": "fix {fixed} installed, reboot needed",
    "update": "fix {fixed} in pending update, then reboot",
}


def _kernel_vulns(
    report: HostReport, relevant: list[OvalCve], kev_ids: set[str]
) -> list[OpenVuln]:
    image = running_kernel_image(report.installed, report.kernel_release)
    if image is None:
        return []
    name = kernel_source_name(image.source)
    newer = _NewerKernels(report, name)
    result: list[OpenVuln] = []
    for cve in relevant:
        if name not in cve.kernels:
            continue
        fixed = cve.kernels[name]
        if fixed is not None and compare_versions(image.source_version, fixed) >= 0:
            continue
        state = newer.fix_state(fixed)
        status = _KERNEL_STATUS[state].format(fixed=fixed) if state in _KERNEL_STATUS else _status_for_fix(fixed)
        result.append(
            OpenVuln(
                source=name,
                binaries=[image.binary],
                installed_version=image.source_version,
                cve_id=cve.cve_id,
                priority=cve.priority,
                status=status,
                kev=cve.cve_id in kev_ids,
                is_kernel=True,
                fix_state=state,
            )
        )
    return result


def find_open_vulns(
    report: HostReport, oval: dict[str, OvalCve], kev_ids: set[str]
) -> list[OpenVuln]:
    if report.vuln_check_problem:
        return []
    relevant = [c for c in oval.values() if _is_relevant(c, kev_ids)]
    vulns = _package_vulns(report, relevant, kev_ids) + _kernel_vulns(
        report, relevant, kev_ids
    )
    vulns.sort(
        key=lambda v: (
            not v.kev,
            priority_rank(v.priority),
            v.source if v.is_kernel else v.binaries[0],
            v.cve_id,
        )
    )
    return vulns


def kev_fix_count(report: HostReport, kev_ids: set[str]) -> int:
    return sum(1 for p in report.packages if any(c in kev_ids for c in p.cves))
