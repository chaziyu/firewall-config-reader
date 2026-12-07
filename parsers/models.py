"""Vendor-neutral dataclass models for unified firewall config analysis & auditing."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PolicyRule:
    """Normalized firewall security policy rule across FortiGate and Palo Alto."""

    vendor: str
    scope: str
    rule_id: str
    name: str
    src_zones: tuple[str, ...] = ()
    dst_zones: tuple[str, ...] = ()
    src_addrs: tuple[str, ...] = ()
    dst_addrs: tuple[str, ...] = ()
    src_negate: bool = False
    dst_negate: bool = False
    services: tuple[str, ...] = ()
    applications: tuple[str, ...] = ()
    action: str = ""
    enabled: bool = True
    log_enabled: bool | None = None
    has_security_profile: bool = False
    nat_enabled: bool = False
    comment: str = ""


@dataclass
class AddressObject:
    """Normalized address object or address group."""

    name: str
    scope: str
    obj_type: str
    value: str = ""
    members: tuple[str, ...] = ()
    comment: str = ""


@dataclass
class ServiceObject:
    """Normalized service object or service group."""

    name: str
    scope: str
    obj_type: str
    protocol: str = ""
    ports: str = ""
    members: tuple[str, ...] = ()
    comment: str = ""


@dataclass
class RouteEntry:
    """Normalized static route entry."""

    scope: str
    destination: str
    gateway: str
    interface: str
    distance: str = ""
    comment: str = ""


@dataclass
class ObjectReference:
    """Reference to an address or service object from a non-policy config section."""

    scope: str
    obj_kind: str  # "address" | "service"
    obj_name: str
    source_type: str
    source_name: str
    field: str


@dataclass
class ConfigBundle:
    """Aggregated vendor-neutral representation of a parsed firewall configuration."""

    vendor: str
    hostname: str
    policies: list[PolicyRule] = field(default_factory=list)
    addresses: list[AddressObject] = field(default_factory=list)
    services: list[ServiceObject] = field(default_factory=list)
    routes: list[RouteEntry] = field(default_factory=list)
    extra_references: list[ObjectReference] = field(default_factory=list)
    wan_interfaces: set[tuple[str, str]] = field(default_factory=set)
