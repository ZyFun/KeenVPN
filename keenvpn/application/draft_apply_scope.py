"""Ограничения записи и распознавания файловой попытки меню."""

import re

from keenvpn.application.contract import ErrorCategory, ErrorDetail
from keenvpn.domain.config_document import parse_strict_json_object
from keenvpn.domain.draft_candidate_state import DraftCandidateState
from keenvpn.domain.draft_snapshot import prepare_snapshot
from keenvpn.domain.source_baseline import BaselineSource


_NETWORK_BLOCKED = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_network_apply_blocked",
    "Изменение может повлиять на сеть. Для применения нужен проверенный временный откат.",
)
_UNKNOWN_SOURCE_CHANGES = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_unknown_source_changes",
    "Изменились источники неизвестного формата. Черновик доступен только для просмотра.",
)
_NO_CHANGES = ErrorDetail(ErrorCategory.UNSUPPORTED, "draft_backup_no_changes", "В черновике нет изменений.")

# Сравниваем лексемы, сохраняя текст ключей, значений и порядок, включая
# экранирование и запись чисел. Игнорируются только пробелы строгого JSON.
_JSON_TOKENS = re.compile(rb'"(?:[^"\\]|\\.)*"|[{}\[\],:]|[^"{}\[\],: \t\r\n]+', re.DOTALL)


def _only_json_whitespace(before: bytes, after: bytes) -> bool:
    try:
        for content in (before, after):
            parse_strict_json_object(content.decode("utf-8"), comments=False)
    except ValueError:
        return False
    return _JSON_TOKENS.findall(before) == _JSON_TOKENS.findall(after)


def check_file_apply_scope(state: DraftCandidateState) -> ErrorDetail | None:
    """До временного отката допустить только правку пробелов существующих частей Xray."""
    if state.has_unknown_source_changes():
        return _UNKNOWN_SOURCE_CHANGES
    before = prepare_snapshot(state.original, require_sorted_parts=True)
    after = prepare_snapshot(state.snapshot, require_sorted_parts=True)
    if before is None or after is None:
        return _NETWORK_BLOCKED
    if before.sources == after.sources:
        return _NO_CHANGES
    xray = BaselineSource.XRAY_CONFIGS
    if any(before.sources[source] != after.sources[source] for source in BaselineSource if source is not xray):
        return _NETWORK_BLOCKED
    old, new = before.sources[xray], after.sources[xray]
    if old is None or new is None or old.keys() != new.keys():
        return _NETWORK_BLOCKED
    if any(old[name] != new[name] and not _only_json_whitespace(old[name], new[name]) for name in old):
        return _NETWORK_BLOCKED
    return None
