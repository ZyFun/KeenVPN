"""Сборка кандидата одиночного профиля Xray из подтверждённых привязок."""

from collections.abc import Callable
from dataclasses import dataclass, replace
import ipaddress
import json
from uuid import UUID

from keenvpn.adapters.xray_profile_links import (
    LinkIssue, PathFamily, PathReferences, XrayProfileBindings, inspect_profile_links,
)
from keenvpn.application.profile_library import LibrarySnapshot, ProfileLibrary, checked_library_snapshot
from keenvpn.application.profile_switch import ProfileRoute, SwitchIssue, SwitchPlan
from keenvpn.domain.config_document import ConfigDocument, parse_strict_json_object
from keenvpn.domain.connection import SecretValue, TrojanConnection
from keenvpn.domain.profile import ConnectionProfile, validate_profile
from keenvpn.domain.source_baseline import BaselineSource, FingerprintState, SourceFingerprint
from keenvpn.domain.xray_config import XrayConfigSet, decode_string_list, has_case_variant, validate_xray_config_set


@dataclass(frozen=True, slots=True, repr=False)
class SingleProfileLayout:
    """Проверенная область управления одного профиля, без группы и закреплённых проб.

    Принадлежность каждого зависимого правила и балансировщика подтверждает
    источник для данной ревизии. Фактический путь не входит в эту привязку.
    """

    bindings: XrayProfileBindings
    configured: UUID
    rules: tuple[int, ...]
    balancer: str | None
    control_revision: str


def _revision(config: XrayConfigSet) -> SourceFingerprint:
    validate_xray_config_set(config)
    return SourceFingerprint(BaselineSource.XRAY_CONFIGS, FingerprintState.PRESENT,
                             parts=tuple((part.name, part.sha256) for part in config.parts))


def _trojan(library, snapshot, key):
    profile = library.get_profile(key)
    if type(profile) is not ConnectionProfile:
        raise ValueError
    validate_profile(profile)
    data = profile.parameters
    if (profile.identity.profile_id != key or profile.identity not in snapshot.identities
            or type(data) is not TrojanConnection or type(data.password) is not SecretValue
            or data.transport != "ws" or data.security != "tls" or type(data.port) is not int
            or not 1 <= data.port <= 65535 or not data.server or not data.password.reveal()
            or any(type(value) is not str or any(ord(c) < 32 or ord(c) == 127 for c in value)
                   for value in (data.server, data.password.reveal(), data.path, data.sni or "",
                                 data.host or "", data.fingerprint or ""))):
        raise ValueError
    return data


def _check_address(data: TrojanConnection, paths: tuple[PathReferences, ...]) -> None:
    try:
        version = ipaddress.ip_address(data.server).version
    except ValueError:
        return
    family = PathFamily.IPV4 if version == 4 else PathFamily.IPV6
    if len(paths) != 1 or paths[0].family not in (family, PathFamily.UNSPECIFIED):
        raise ValueError("Числовой адрес не соответствует семейству выхода.")


def _replace_connection(item: dict, before: TrojanConnection, after: TrojanConnection) -> None:
    """Проверить каждый путь по библиотеке. Не переносить чужие параметры TLS или заголовки."""
    if (item["protocol"].lower() != "trojan"
            or has_case_variant(item, frozenset({"settings", "streamSettings", "tag", "protocol"}))
            or item["settings"].keys() != {"servers"}):
        raise ValueError
    server, = item["settings"]["servers"]
    stream = item["streamSettings"]
    tls, ws = stream["tlsSettings"], stream["wsSettings"]
    if (stream.keys() - {"network", "security", "tlsSettings", "wsSettings", "sockopt"}
            or stream["network"] != "ws" or stream["security"] != "tls"
            or tls.keys() - {"serverName", "fingerprint", "allowInsecure"}
            or tls.get("allowInsecure", False) is not False or ws.keys() - {"path", "host"}
            or server != {"address": before.server, "port": before.port, "password": before.password.reveal()}
            or type(server["port"]) is not int or ws.get("path") != before.path
            or tls.get("serverName", before.server) != (before.sni or before.server)
            or tls.get("fingerprint") != before.fingerprint
            or ws.get("host", before.server) != (before.host or before.server)):
        raise ValueError
    server.update(address=after.server, port=after.port, password=after.password.reveal())
    tls["serverName"] = after.sni or after.server
    if after.fingerprint is None:
        tls.pop("fingerprint", None)
    else:
        tls["fingerprint"] = after.fingerprint
    ws.update(host=after.host or after.server, path=after.path)


def _part(part: ConfigDocument, data: dict) -> ConfigDocument:
    if data == part.export():
        return part
    # Комментарии и произвольные десятичные числа нельзя терять при сериализации.
    source = part.content.decode("utf-8")
    parse_strict_json_object(source, comments=False)

    def unsupported(_value):
        raise ValueError

    json.loads(source, parse_float=unsupported)
    return ConfigDocument(part.name, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode())


def _rewrite(container, key, replacements):
    prefixes = decode_string_list(container[key])
    values = []
    for prefix in prefixes:
        matches = [new for old, new in replacements.items() if old.startswith(prefix)]
        values.extend(matches or [prefix])
    if tuple(values) != prefixes:
        container[key] = values


def _linked(item: PathReferences) -> bool:
    return bool(item.direct_rules or item.selectors or item.fallbacks or item.observatory or item.burst_observatory)


def _observed_families(paths: tuple[PathReferences, ...]) -> dict[PathFamily, tuple[bool, bool]]:
    return {path.family: (bool(path.observatory), bool(path.burst_observatory)) for path in paths}


def _managed_routing(documents, layout, old, tags):
    """Проверить принадлежность каждой ссылки, в том числе при повторном чтении назначения."""
    routing = next(doc["routing"] for doc in documents if doc.get("routing") is not None)
    rules = {index for path in old for index in (*path.direct_rules, *path.balancer_rules)}
    if (not rules or type(layout.rules) is not tuple or any(type(i) is not int for i in layout.rules)
            or tuple(sorted(rules)) != layout.rules):
        raise ValueError
    pools = {i for path in old for i, _ in path.selectors} | {i for path in old for i in path.fallbacks}
    pool = None
    if pools:
        index, = pools
        pool = routing["balancers"][index]
        if (type(layout.balancer) is not str or pool["tag"] != layout.balancer
                or any(not any(i == index for i, _ in path.selectors) for path in old)
                or any(not any(tag.startswith(prefix) for tag in tags)
                       for prefix in decode_string_list(pool["selector"]))):
            raise ValueError
        fallback = pool.get("fallbackTag")
        if not fallback or (fallback not in tags and any(
            fallback in bound for _, bound in layout.bindings.assignments
        )):
            raise ValueError
    elif layout.balancer is not None:
        raise ValueError
    return routing, rules, pool


def _update_links(documents, layout, old, replacements):
    routing, rules, pool = _managed_routing(documents, layout, old, replacements)
    if pool is not None:
        strategy = pool.get("strategy")
        settings = strategy.get("settings") if strategy is not None else None
        # Шаблоны стоимости зависят от тегов. Даже ранее пустое совпадение
        # может начать выбирать новый выход. Не интерпретировать их как selector.
        if settings is not None and (type(settings) is not dict
                                     or has_case_variant(settings, frozenset({"costs"}))
                                     or settings.get("costs", []) != []):
            raise ValueError
        _rewrite(pool, "selector", replacements)
        fallback = pool["fallbackTag"]
        if fallback in replacements:
            pool["fallbackTag"] = replacements[fallback]
    for index in rules:
        rule = routing["rules"][index]
        if rule.get("outboundTag") in replacements:
            rule["outboundTag"] = replacements[rule["outboundTag"]]
    for doc in documents:
        for section in ("observatory", "burstObservatory"):
            if doc.get(section) is not None:
                _rewrite(doc[section], "subjectSelector", replacements)


class XrayProfileEngine:
    """Сведения о привязках приходят отдельно от файлов и параметров профиля."""

    def __init__(self, layout: Callable[[SourceFingerprint], SingleProfileLayout | None]) -> None:
        self._layout = layout

    def assignment(self, config: XrayConfigSet, library: ProfileLibrary) -> tuple[ProfileRoute, dict[UUID, tuple[str, ...]], str]:
        return self.confirmed_assignment(config, checked_library_snapshot(library.snapshot()))

    def confirmed_assignment(self, config: XrayConfigSet, snapshot: LibrarySnapshot):
        """Сверить таблицу с переданным снимком, в том числе под общей блокировкой библиотеки."""
        revision = _revision(config)
        layout = self._layout(revision)
        links = inspect_profile_links(layout.configured, snapshot, config, layout.bindings)
        if (type(layout) is not SingleProfileLayout or type(layout.control_revision) is not str
                or not layout.control_revision or type(links) is not tuple or not links):
            raise ValueError("Привязки не подтверждены.")
        docs = [part.export() for part in config.parts]
        paths = tuple(docs[item.part]["outbounds"][item.outbound]["tag"] for item in links)
        _managed_routing(docs, layout, links, paths)
        return (ProfileRoute(layout.configured, revision, paths),
                dict(layout.bindings.assignments), layout.control_revision)

    def plan(self, config: XrayConfigSet, library: ProfileLibrary, target: UUID) -> SwitchPlan | SwitchIssue:
        try:
            revision = _revision(config)
            layout = self._layout(revision)
            if (type(layout) is not SingleProfileLayout or type(layout.control_revision) is not str
                    or not layout.control_revision or type(layout.configured) is not UUID):
                return SwitchIssue.BINDINGS
            if type(target) is not UUID:
                return SwitchIssue.UNKNOWN
            snapshot = checked_library_snapshot(library.snapshot())
            if target == layout.configured:
                return SwitchIssue.SAME
            bindings = layout.bindings
            old = inspect_profile_links(layout.configured, snapshot, config, bindings)
            existing = inspect_profile_links(target, snapshot, config, bindings)
            if existing is LinkIssue.UNKNOWN_PROFILE:
                return SwitchIssue.UNKNOWN
            if type(old) is not tuple or not old or type(existing) is not tuple:
                return SwitchIssue.BINDINGS
            if (any(not (item.direct_rules or item.balancer_rules) for item in old)
                    or any(_linked(item) for item in existing)
                    or existing and {item.family for item in existing} != {item.family for item in old}):
                return SwitchIssue.UNSUPPORTED
            source = _trojan(library, snapshot, layout.configured)
            destination = _trojan(library, snapshot, target)
            _check_address(source, old)
            _check_address(destination, existing or old)
            docs = [part.export() for part in config.parts]
            if any(doc.get("reverse") is not None or has_case_variant(doc, frozenset({"reverse"}))
                   for doc in docs):
                return SwitchIssue.UNSUPPORTED
            dormant = {}
            for item in existing:
                outbound = docs[item.part]["outbounds"][item.outbound]
                _replace_connection(config.parts[item.part].export()["outbounds"][item.outbound], destination, destination)
                dormant[item.family] = outbound["tag"]
            replacements = {}
            for item in old:
                outbound = docs[item.part]["outbounds"][item.outbound]
                tag = outbound["tag"]
                if existing:
                    _replace_connection(config.parts[item.part].export()["outbounds"][item.outbound], source, source)
                    replacements[tag] = dormant[item.family]
                else:
                    _replace_connection(outbound, source, destination)
                    outbound["tag"] = replacements[tag] = f"kv-{target.hex}-{item.family.value}"
            _update_links(docs, layout, old, replacements)
            candidate = XrayConfigSet(tuple(_part(part, doc) for part, doc in zip(config.parts, docs, strict=True)))
            after_revision = _revision(candidate)
            after = replace(bindings, xray_revision=after_revision)
            if not existing:
                tags = dict(bindings.assignments)
                tags[layout.configured] = ()
                tags[target] = tuple(replacements.values())
                after = replace(after, assignments=tuple(tags.items()))
            linked = inspect_profile_links(target, snapshot, candidate, after)
            if (type(linked) is not tuple or len(linked) != len(old) or not all(map(_linked, linked))
                    or _observed_families(linked) != _observed_families(old)
                    or checked_library_snapshot(library.snapshot()) != snapshot):
                return SwitchIssue.BINDINGS
            ordered = tuple(docs[path.part]["outbounds"][path.outbound]["tag"] for path in linked)
            # Порядок в JSON нужен для сопоставления, приоритет проб задаёт семейство.
            priority = tuple(tag for _, tag in sorted(zip(linked, ordered, strict=True),
                                                       key=lambda pair: pair[0].family is PathFamily.IPV6))
            direct = tuple(tag for path, tag in zip(linked, ordered, strict=True) if path.direct_rules)
            original_direct = tuple(tag for path, tag in zip(old, replacements, strict=True) if path.direct_rules)
            private = tuple(dict.fromkeys(config.parts[path.part].name for path in (*old, *existing)))
            return SwitchPlan(ProfileRoute(layout.configured, revision, tuple(replacements)),
                              ProfileRoute(target, after_revision, ordered), candidate, snapshot.revision,
                              layout.control_revision, bindings.assignments, after.assignments, private,
                              config, priority, direct, original_direct)
        except Exception:
            return SwitchIssue.UNSUPPORTED
