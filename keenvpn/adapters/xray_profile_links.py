"""Ссылки на выходы одного профиля в уже прочитанных частях Xray.

Привязки поставляет доверенный источник для конкретной пары ревизий.
Адаптер не выводит их из имён, адресов, текущего пути контроллера или
положения в списке. Результат описывает структуру, не разрешает запись.
"""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from keenvpn.application.profile_library import LibrarySnapshot, checked_library_snapshot
from keenvpn.domain.routing import RoutingAction
from keenvpn.domain.routing_import import (
    VPN_OUTBOUND_PROTOCOLS, ImportReason, balancer_fallbacks, inspect_routing_declarations,
)
from keenvpn.domain.source_baseline import (
    BaselineSource, FingerprintState, SourceFingerprint, validate_source_fingerprint,
)
from keenvpn.domain.xray_config import (
    RuleTargetKind, XrayConfigSet, api_handler_conflict, api_handler_tag, candidate_references,
    config_case_variants, decode_string_list, effective_api_section, has_case_variant, tag_repeats, validate_xray_config_set,
)


@dataclass(frozen=True, slots=True, repr=False)
class XrayProfileBindings:
    """Полное подтверждённое соответствие на момент сверки, только в памяти.

    Пустой набор тегов явно обозначает профиль без выходов. Пропущенная
    запись означает недостаток сведений, даже если имя совпадает с тегом.
    """

    library_revision: str
    xray_revision: SourceFingerprint
    assignments: tuple[tuple[UUID, tuple[str, ...]], ...]


class LinkIssue(StrEnum):
    """Безопасные причины, по которым нельзя установить связи."""

    UNKNOWN_PROFILE = "profile_not_found"
    NO_BINDINGS = "profile_bindings_missing"
    STALE_LIBRARY = "profile_library_changed"
    STALE_XRAY = "profile_xray_changed"
    AMBIGUOUS = "profile_bindings_ambiguous"
    UNSUPPORTED = "profile_references_unsupported"
    SELECTOR = "profile_selector_ambiguous"
    DIRECT = "profile_direct_fallback"


class PathFamily(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    UNSPECIFIED = "unspecified"


@dataclass(frozen=True, slots=True)
class PathReferences:
    """Позиции с нуля в тех же частях, правилах и балансировщиках Xray."""

    part: int
    outbound: int
    family: PathFamily
    direct_rules: tuple[int, ...]
    balancer_rules: tuple[int, ...]
    selectors: tuple[tuple[int, int], ...]
    fallbacks: tuple[int, ...]
    observatory: tuple[int, ...]
    burst_observatory: tuple[int, ...]


def _assignments(library, bindings):
    profiles = {item.profile_id: item.protocol for item in library.identities}
    seen = set()
    owners = {}
    if type(bindings.assignments) is not tuple:
        return None
    for entry in bindings.assignments:
        if type(entry) is not tuple or len(entry) != 2:
            return None
        key, tags = entry
        if (type(key) is not UUID or key not in profiles or key in seen
                or type(tags) is not tuple or len(tags) > 2):
            return None
        seen.add(key)
        for tag in tags:
            if type(tag) is not str or not tag or tag in owners:
                return None
            owners[tag] = (key, profiles[key])
    return owners if seen == profiles.keys() else None


def _family(outbound):
    stream = outbound.get("streamSettings") or {}
    sockopt = stream.get("sockopt") or {}
    if has_case_variant(sockopt, frozenset({"domainStrategy"})):
        return None
    strategy = sockopt.get("domainStrategy", "")
    if type(strategy) is not str:
        return None
    match strategy.lower():
        case "forceipv4":
            return PathFamily.IPV4
        case "forceipv6":
            return PathFamily.IPV6
        case "" | "asis" | "useip" | "useipv4v6" | "useipv6v4" | "useipv4" | "useipv6":
            return PathFamily.UNSPECIFIED
    return None


def _paths(documents, owners):
    paths = {}
    families = {}
    for part, document in enumerate(documents):
        for index, outbound in enumerate(document.get("outbounds") or ()):
            tag, protocol = outbound["tag"], outbound["protocol"].lower()
            if protocol not in VPN_OUTBOUND_PROTOCOLS:
                continue
            if tag not in owners or owners[tag][1] != protocol:
                return None
            key = owners[tag][0]
            family = _family(outbound)
            known = families.setdefault(key, set())
            if (family is None or family in known
                    or known and PathFamily.UNSPECIFIED in (known | {family})):
                return None
            known.add(family)
            paths[tag] = (part, index, family)
    return paths if paths.keys() == owners.keys() else None


def _selectors(value, tags, owners):
    """Каждый префикс однозначно относится к профилю, один путь учитывается один раз."""
    prefixes = decode_string_list(value)
    if not prefixes:
        return None
    positions = {}
    for index, prefix in enumerate(prefixes):
        matches = [tag for tag in tags if tag.startswith(prefix)]
        if (not prefix or not matches or any(tag not in owners or tag in positions for tag in matches)
                or len({owners[tag][0] for tag in matches}) != 1):
            return None
        positions.update(dict.fromkeys(matches, index))
    return positions


def _references(config, documents, owners, profile_id):
    scheme, declarations = inspect_routing_declarations(config)
    refs = candidate_references(config)
    repeats = tag_repeats(config.parts)
    # VPN с защитным BLOCK не сводится к одному действию политики.
    # Тип каждого fallback ниже проверяется отдельно, в том числе без правил.
    if (set(declarations) - {ImportReason.FALLBACK_MIXED}
            or set(scheme.reasons) - {ImportReason.FINAL_RULE_UNRESOLVED, ImportReason.RULE_ACTION_UNRESOLVED}
            or config_case_variants(config.parts) or refs.schema_invalid or refs.missing_inbound or refs.duplicate_inbound
            or repeats.within_parts or repeats.between_parts or api_handler_conflict(config.parts)
            or any(group.target.reasons not in ((), (ImportReason.FALLBACK_MIXED,))
                   and not group.api_service for group in scheme.groups)):
        return LinkIssue.UNSUPPORTED

    sections = {}
    for document in documents:
        for name in ("api", "routing", "observatory", "burstObservatory"):
            if document.get(name) is not None:
                if name in sections or type(document[name]) is not dict:
                    return LinkIssue.UNSUPPORTED
                sections[name] = document[name]
    paths = _paths(documents, owners)
    if paths is None:
        return LinkIssue.AMBIGUOUS
    tags = {item["tag"] for doc in documents for item in doc.get("outbounds") or ()}
    api = api_handler_tag(effective_api_section(documents))
    if api is not None:
        tags.add(api)

    fallback_targets = balancer_fallbacks(config)
    if fallback_targets is None:
        return LinkIssue.UNSUPPORTED
    balancers = sections["routing"].get("balancers") or ()
    selectors = []
    for balancer, fallback in zip(balancers, fallback_targets, strict=True):
        selected = _selectors(balancer.get("selector"), tags, owners)
        if selected is None:
            return LinkIssue.SELECTOR
        if fallback is not None:
            if fallback.action is RoutingAction.DIRECT:
                return LinkIssue.DIRECT
            if fallback.action not in (RoutingAction.BLOCK, RoutingAction.VPN):
                return LinkIssue.UNSUPPORTED
        selectors.append(selected)

    observations = {}
    for name in ("observatory", "burstObservatory"):
        if name in sections:
            subjects = sections[name].get("subjectSelector")
            if type(subjects) is not list:
                return LinkIssue.UNSUPPORTED
            selected = _selectors(subjects, tags, owners)
            if selected is None:
                return LinkIssue.SELECTOR
            observations[name] = selected

    result = []
    for tag, position in paths.items():
        if owners[tag][0] != profile_id:
            continue
        by_selector = tuple((i, hits[tag]) for i, hits in enumerate(selectors) if tag in hits)
        by_fallback = tuple(i for i, target in enumerate(fallback_targets) if target and target.tag == tag)
        pools = {balancers[i]["tag"] for i, _ in by_selector} | {balancers[i]["tag"] for i in by_fallback}
        result.append(PathReferences(
            *position,
            tuple(g.index for g in scheme.groups
                  if g.target.kind is RuleTargetKind.OUTBOUND and g.target.tag == tag),
            tuple(g.index for g in scheme.groups
                  if g.target.kind is RuleTargetKind.BALANCER and g.target.tag in pools),
            by_selector, by_fallback,
            tuple(i for subject, i in observations.get("observatory", {}).items() if subject == tag),
            tuple(i for subject, i in observations.get("burstObservatory", {}).items() if subject == tag),
        ))
    return tuple(result)


def inspect_profile_links(
    profile_id: UUID, library: LibrarySnapshot, config: XrayConfigSet, bindings: XrayProfileBindings | None,
) -> tuple[PathReferences, ...] | LinkIssue:
    """Прочитать ссылки по UUID. Пустой кортеж означает явное отсутствие выходов.

    Проверяется принадлежность ссылок, а не параметры соединения, условия
    правил, состояние контроллера, доступность VPN или возможность применения.
    Никакая ветвь не обновляет привязки и не импортирует настройки.
    """
    try:
        checked_library_snapshot(library)
        if type(profile_id) is not UUID or not any(p.profile_id == profile_id for p in library.identities):
            return LinkIssue.UNKNOWN_PROFILE
        if type(bindings) is not XrayProfileBindings:
            return LinkIssue.NO_BINDINGS
        if type(bindings.library_revision) is not str or bindings.library_revision != library.revision:
            return LinkIssue.STALE_LIBRARY
        validate_xray_config_set(config)
        revision = bindings.xray_revision
        validate_source_fingerprint(revision)
        if (revision.source is not BaselineSource.XRAY_CONFIGS or revision.state is not FingerprintState.PRESENT
                or revision.parts != tuple((part.name, part.sha256) for part in config.parts)):
            return LinkIssue.STALE_XRAY
        owners = _assignments(library, bindings)
        if owners is None:
            return LinkIssue.AMBIGUOUS
        return _references(config, [part.export() for part in config.parts], owners, profile_id)
    except Exception:
        # Ошибки повторной проверки приватных моделей не должны раскрыть данные источников.
        return LinkIssue.UNSUPPORTED
