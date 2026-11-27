"""Split in-scope events into ``attacker`` and ``owner-likely`` using a trusted-sources file.

An event is ``owner-likely`` when its source IP falls in a trusted CIDR and its user agent contains
a trusted substring (an empty list means "no constraint" for that field; with both lists empty
nothing is trusted). Everything else from a tainted credential is ``attacker``. Owner-likely events
stay in scope and are reported separately: a leaked key that the owner keeps using is still leaked.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

import yaml

ATTACKER = "attacker"
OWNER_LIKELY = "owner-likely"
_KNOWN_KEYS = {"cidrs", "user_agents"}


@dataclass(frozen=True)
class TrustedSources:
    cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    user_agents: tuple[str, ...] = ()

    def is_trusted(self, event: dict) -> bool:
        if not self.cidrs and not self.user_agents:
            return False
        if self.cidrs and not _ip_in(event.get("sourceIPAddress"), self.cidrs):
            return False
        agent = str(event.get("userAgent") or "")
        return not self.user_agents or any(token in agent for token in self.user_agents)


def _ip_in(value: object, cidrs: tuple) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return any(address in net for net in cidrs if net.version == address.version)


def parse_trusted_sources(document: object) -> TrustedSources:
    if document is None:
        return TrustedSources()
    if not isinstance(document, dict):
        raise ValueError("trusted-sources file must be a mapping with cidrs and user_agents")
    unknown = set(document) - _KNOWN_KEYS
    if unknown:
        raise ValueError(f"unknown trusted-sources keys: {sorted(unknown)}")
    cidrs = document.get("cidrs") or []
    agents = document.get("user_agents") or []
    if not isinstance(cidrs, list) or not isinstance(agents, list):
        raise ValueError("cidrs and user_agents must be lists")
    if not all(isinstance(a, str) and a for a in agents):
        raise ValueError("user_agents must be non-empty strings")
    try:
        networks = tuple(ipaddress.ip_network(str(c), strict=False) for c in cidrs)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR in trusted-sources file: {exc}") from exc
    return TrustedSources(cidrs=networks, user_agents=tuple(agents))


def load_trusted_sources(path: str | Path) -> TrustedSources:
    with open(path, encoding="utf-8") as handle:
        return parse_trusted_sources(yaml.safe_load(handle))


@dataclass(frozen=True)
class Attribution:
    attacker: tuple[dict, ...]
    owner_likely: tuple[dict, ...]

    def verdicts(self) -> dict[str, str]:
        verdicts = {e["eventID"]: ATTACKER for e in self.attacker}
        verdicts.update({e["eventID"]: OWNER_LIKELY for e in self.owner_likely})
        return verdicts


def attribute(scoped_events: tuple[dict, ...] | list[dict], trusted: TrustedSources) -> Attribution:
    attacker: list[dict] = []
    owner: list[dict] = []
    for event in scoped_events:
        (owner if trusted.is_trusted(event) else attacker).append(event)
    return Attribution(attacker=tuple(attacker), owner_likely=tuple(owner))
