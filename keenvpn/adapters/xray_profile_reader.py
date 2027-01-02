"""Чтение поддерживаемой части выходов. Нет порта записи Xray и команд управления."""

from dataclasses import replace
import ipaddress
import json

from keenvpn.adapters.protocols import bundled_protocols
from keenvpn.adapters.trojan_uri import valid_trojan_server
from keenvpn.adapters.xray_profile_links import PathFamily, _family
from keenvpn.adapters.xray_profile_switch import _replace_connection, _revision
from keenvpn.application.ports import XrayConfigSource
from keenvpn.application.profile_reconciliation import Endpoint, Inventory
from keenvpn.application.profile_switch import SnapshotAssignment
from keenvpn.domain.connection import SecretValue, TrojanConnection
from keenvpn.domain.manager_metadata import metadata_revision
from keenvpn.domain.profile import ConnectionProfile
from keenvpn.domain.routing_import import VPN_OUTBOUND_PROTOCOLS
from keenvpn.domain.xray_config import (
    api_handler_conflict, config_case_variants, decode_string_list, tag_repeats,
)


def _entries(section: dict, key: str) -> list[dict]:
    """В Xray null равнозначен отсутствующему списку, прочие типы требуют отказа."""
    value = section.get(key)
    if value is None:
        return []
    if type(value) is not list or any(type(item) is not dict for item in value):
        raise ValueError
    return value


def _fingerprint(value) -> str:
    return metadata_revision(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                        separators=(",", ":"), allow_nan=False).encode())


def _check(params: TrojanConnection) -> None:
    if (type(params) is not TrojanConnection or type(params.password) is not SecretValue
            or params.security != "tls" or params.transport != "ws"
            or type(params.port) is not int or not 1 <= params.port <= 65535
            or type(params.server) is not str or not valid_trojan_server(params.server)
            or not params.password.reveal() or type(params.path) is not str):
        raise ValueError
    for value in (params.server, params.password.reveal(), params.path, params.sni, params.host, params.fingerprint):
        if value is not None and (type(value) is not str or not value.isprintable() or "trojan://" in value.lower()):
            raise ValueError


def _extract(item, family):
    """Сверить разбор с поддержанным контрактом обратного преобразования на отдельной копии."""
    if (item.keys() - {"protocol", "tag", "settings", "streamSettings"}
            or item["protocol"] != "trojan" or family is None):
        raise ValueError
    server, = item["settings"]["servers"]
    stream = item["streamSettings"]
    tls, ws = stream["tlsSettings"], stream["wsSettings"]
    if (type(server) is not dict or type(tls) is not dict or type(ws) is not dict
            or type(stream.get("sockopt", {})) is not dict
            or stream.get("sockopt", {}).keys() - {"mark", "domainStrategy"}
            or any(key in scope and (type(scope[key]) is not str or not scope[key])
                   for scope, key in ((tls, "serverName"), (tls, "fingerprint"), (ws, "host")))):
        raise ValueError
    params = TrojanConnection(server["address"], server["port"], SecretValue(server["password"]),
                              ws["path"], tls.get("serverName"), ws.get("host"), tls.get("fingerprint"))
    _check(params)
    if family is not PathFamily.UNSPECIFIED:
        try:
            version = ipaddress.ip_address(params.server).version
        except ValueError:
            pass
        else:
            if family is not (PathFamily.IPV4 if version == 4 else PathFamily.IPV6):
                raise ValueError
    # Объект получен из export(), исходные байты и модель не меняются.
    _replace_connection(item, params, params)
    return params


class XrayProfileReader:
    """Ревизия по всем байтам, сравнение полей по значениям. Выбор контроллера сюда не входит."""

    def __init__(self, source: XrayConfigSource | None, engine: SnapshotAssignment | None = None) -> None:
        self.requires_assignment = engine is not None
        self._engine = engine
        self._source = source
        self._module = bundled_protocols().by_protocol("trojan")

    def fields(self, parameters):
        _check(parameters)
        return tuple((item.name, _fingerprint(parameters.password.reveal() if item.name == "password"
                                               else getattr(parameters, item.name)))
                     for item in self._module.fields if item.name != "name")

    def change(self, profile, field, value):
        if (type(profile.parameters) is not self._module.parameters_type
                or field not in {item.name for item in self._module.fields}
                or type(value) is not str or not value.strip() or "trojan://" in value.lower()
                or field != "name" and not value.isprintable()):
            raise ValueError
        if field == "name":
            return ConnectionProfile(replace(profile.identity, name=value), profile.parameters)
        if field == "port":
            if not value.isascii() or not value.isdecimal() or len(value) > 5:
                raise ValueError
            value = int(value)
        elif field == "password":
            value = SecretValue(value)
        elif field in ("sni", "host", "fingerprint") and value == "-":
            value = None
        params = replace(profile.parameters, **{field: value})
        _check(params)
        return ConnectionProfile(profile.identity, params)

    def read(self, snapshot) -> Inventory:
        config = self._source.current_xray_config()
        revision = _revision(config)
        if not config.parts:
            raise ValueError
        documents = [part.export() for part in config.parts]
        routing = [doc["routing"] for doc in documents if doc.get("routing") is not None]
        if any(type(section) is not dict for section in routing):
            raise ValueError
        rules = [rule for section in routing for rule in _entries(section, "rules")]
        pools = [pool for section in routing for pool in _entries(section, "balancers")]
        repeats = tag_repeats(config.parts)
        repeated = repeats.within_parts + repeats.between_parts
        duplicate_tags = {item.tag for item in repeated if item.section == "outbounds"}
        duplicate_groups = {item.tag for item in repeated if item.section == "balancers"}
        ambiguous = bool(config_case_variants(config.parts)
                         or api_handler_conflict(config.parts) or len(routing) > 1)
        rows = []
        members = []
        number = 0
        for doc in documents:
            for item in _entries(doc, "outbounds"):
                number += 1
                tag = item.get("tag")
                if (type(tag) is not str or not tag or not tag.isprintable() or len(tag) > 256
                        or "://" in tag):
                    if item.get("protocol", "").lower() in VPN_OUTBOUND_PROTOCOLS:
                        rows.append(Endpoint(None, number, "", None, (), False, False))
                    continue
                groups = {pool["tag"] for pool in pools if pool.get("fallbackTag") == tag or
                          any(tag.startswith(prefix) for prefix in decode_string_list(pool.get("selector")) or ())}
                members.extend((group, tag) for group in groups)
                if item.get("protocol", "").lower() not in VPN_OUTBOUND_PROTOCOLS:
                    continue
                try:
                    family = _family(item)
                    params = _extract(item, family)
                    fields = self.fields(params)
                except (TypeError, ValueError, KeyError, AttributeError):
                    family, params, fields = None, None, ()
                used = any(rule.get("outboundTag") == tag or rule.get("balancerTag") in groups for rule in rules)
                conflict = tag in duplicate_tags or not duplicate_groups.isdisjoint(groups)
                rows.append(Endpoint(tag, number, family.value if family else "", params, fields, bool(groups), used,
                                     ambiguous=conflict))
        assignments = control = None
        if self._engine is not None:
            try:
                route, bound, control = self._engine.confirmed_assignment(config, snapshot)
                if route.revision != revision:
                    raise ValueError
                assignments = tuple(bound.items())
            except Exception:
                # Отсутствующая или устаревшая доверенная таблица не означает пустой набор выходов.
                assignments, ambiguous = (), True
        return Inventory(revision, tuple(rows), _fingerprint(rules), _fingerprint((pools, sorted(members))),
                         ambiguous, assignments, control)
