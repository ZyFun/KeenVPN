# Прикладные сценарии

Пакет `keenvpn.application` содержит сценарии, которые принимают типизированную
команду и возвращают структурированный результат. Сценарии не печатают,
не читают терминал и не запрашивают подтверждение: отображение результата
и диалог с пользователем остаются на стороне вызывающего кода.

Доступны сценарии:

| Команда | Обработчик | Что делает |
| --- | --- | --- |
| `InspectConnectionLink` | `InspectConnectionLinkHandler` | Разбирает ссылку подключения и показывает её формат без значений полей |
| `InspectConnectionProfile` | `InspectConnectionProfileHandler` | Читает профиль по ID и показывает его общую структуру без имени и параметров подключения |
| `InspectProfileLink` | `InspectProfileLinkHandler` | Проверяет сборку общего профиля из URI в памяти через реестр, возвращает только общую структуру |
| `edit_profile` | `ProfileEditHandler` | [Сверяет и изменяет библиотеку](#сверка-и-правка-профиля) без включения профиля |
| `list_profiles`, `add_profile_link` | `ProfileLibraryHandler` | [Читает библиотеку, готовит и подтверждает добавление](#библиотека-профилей) без применения в Xray |
| `InspectProtocolSupport` | `InspectProtocolSupportHandler` | Проверяет доступность модуля и операции по [явному реестру](protocol-registry.md), не выполняя операцию |
| `ExplainRoute` | `ExplainRouteHandler` | Строит [статическое объяснение маршрута](routing-explanation.md) по правилам из порта или по политике импортированной схемы (`from_import`) |
| `ResolveKeeneticPolicy` | `ResolveKeeneticPolicyHandler` | Находит ID [политики Keenetic](keenetic-policies.md) по описанию в текущем списке источника; неоднозначность не разрешает сам |
| `InspectKeeneticState` | `InspectKeeneticStateHandler` | Читает [состояние Keenetic](keenetic-state.md) из четырёх раздельных источников и возвращает счётчики и технические идентификаторы без MAC, имён и адресов |
| `InspectProxyConfig` | `InspectProxyConfigHandler` | Читает [конфигурацию Xray и XKeen](proxy-config.md): части Xray, `xkeen.json`, параметры init и три списка через раздельные источники и возвращает структурную сводку без доменов, адресов, путей и паролей |
| `InspectConnections` | `InspectConnectionsHandler` | Показывает [список подключений](proxy-config.md#список-подключений) — outbound и балансировщики Xray из безопасной сводки поверх `InspectProxyConfigHandler.read()`: позиции, теги после проверки формата, известные протоколы, селекторы, `fallbackTag` и стратегии; адреса, порты, пароли и ссылки не читаются |
| `InspectInstallation` | `InspectInstallationHandler` | Читает [существующую установку](installation.md) поверх двух сценариев выше и двух портов: состояние Keenetic, конфигурацию Xray и XKeen, инвентарь геобаз со ссылками правил на наборы и наблюдение процесса Xray, и добавляет пассивные [проверки](#статусы-проверок) по прочитанным данным; отказ любого источника завершает чтение его кодом без частичного результата |
| `InspectStatusSummary` | `InspectStatusSummaryHandler` | Собирает [сводку состояния](status-summary.md) по семи областям — ядро Xray, перехват, доступность VPN, DNS и порт 53, автозапуск, режим резерва и черновик — для шапки главного меню и пункта «Сводка»: читает источники конфигурации Xray и XKeen по одному и наблюдение процесса; отказ или неподключённый источник даёт «не проверено» только своим областям, сетевые проверки не выполняются |
| `ImportRoutingScheme` | `ImportRoutingSchemeHandler` | Переводит действующие [правила Xray в модель маршрутизации](routing-import.md) поверх `InspectProxyConfigHandler.read()`: группы условий в порядке файла, явные действия, неизвестные значения и поля только для просмотра, политика без выдуманного финального правила |
| `InspectManagerMetadata` | `InspectManagerMetadataHandler` | Читает [метаданные менеджера](manager-metadata.md) из хранилища и показывает вариант хранения, состояния ролей и лимиты истории без путей, идентификаторов хранилищ и ревизии |
| `ImportStoragePlacement` | `ImportStoragePlacementHandler` | Сохраняет обнаруженное размещение хранилищ и лимиты истории в метаданных менеджера как есть: создаёт или дописывает раздел размещения, совпадение не записывает, расхождение отклоняет без перезаписи; раздел записей правил и неизвестные поля файла сохраняет |
| `InspectDraft` | `InspectDraftHandler` | Читает [сессию черновика](draft-session.md) из хранилища и показывает её идентификатор, [токен ревизии](#сессия-черновика), время создания, число неизвестных полей и состояния зафиксированных источников без пути, ревизии файла и хешей; отсутствие черновика — успех с `present=False` |
| `CreateDraft` | `CreateDraftHandler` | Создаёт одну [сессию черновика](draft-session.md) с новым идентификатором, временем создания UTC и [исходными отпечатками](draft-session.md#исходные-отпечатки) управляемых источников; существующий черновик не перезаписывается, недоступный источник — отказ без записи. Черновик ничего не применяет |
| `UpdateDraft` | `UpdateDraftHandler` | Сохраняет [полный кандидат](draft-session.md#редактирование-сохранённого-кандидата) по идентификатору и токену ревизии, сохраняя исходные отпечатки; возвращает `DraftView` с токеном записанных байтов. Источники на роутере не читаются, конфигурация не применяется |
| `DiscardDraft` | `DiscardDraftHandler` | Отменяет черновик с идентификатором и токеном ревизии из команды: удаляет только файл сессии по ревизии из чтения, ничего не применяя; другой черновик или токен — [конфликт](#конфликт-ревизий) без удаления; повторная отмена — успех `already_absent` после закрепления отсутствия на диске |
| `InspectMenuExit` | `InspectMenuExitHandler` | Решает, можно ли [выйти из меню](cli-menu.md#выход-при-неприменённом-черновике) без вопроса: один раз читает [сессию черновика](draft-session.md); нет черновика — выход, есть черновик или хранилище не прочитано — вопрос «остаться или выйти, сохранив черновик», хранилище не подключено — выход с причиной `draft_store_not_connected`; ничего не записывает |
| `CheckDraftBaseline` | `CheckDraftBaselineHandler` | Проверяет, не устарел ли черновик с идентификатором и токеном ревизии из команды: повторно читает все управляемые источники и сравнивает их с [исходными отпечатками](draft-session.md#исходные-отпечатки); изменившийся, исчезнувший, появившийся, незафиксированный или непрочитанный источник — [конфликт](#конфликт-ревизий) с записью по каждому источнику; ничего не записывает |
| `CheckDraftCandidate` | `CheckDraftCandidateHandler` | Проверяет переданный в памяти кандидат на исходной ревизии черновика и возвращает результаты по Xray, порядку правил, геобазам и DNS. [Вход и результат](draft-session.md#предварительная-проверка-кандидата) |
| `CheckInstalledXray` | `CheckInstalledXrayHandler` | Передаёт кандидат и ресурсы в порт проверки установленным ядром. [Условия исполнения и результат](draft-session.md#проверка-установленным-xray) |
| `CompareDraft` | `CompareDraftHandler` | Сверяет два полных снимка с ревизией черновика и показывает операции изменения файлов и native-настроек. [Формат отчёта и отказы](draft-session.md#сравнение-двух-снимков) |
| `CompareSavedDraft` | `CompareSavedDraftHandler` | Читает полные снимки одной сохранённой ревизии и передаёт их общему `CompareDraft`; [контракт](draft-session.md#проверки-сохранённого-кандидата) |
| `CheckSavedDraft` | `CheckSavedDraftHandler` | Связывает сохранённый кандидат и ожидаемые Geo-ревизии с общими проверками; выдаёт раздельные статический и бинарный результаты, отменяет весь отчёт при конфликте; [контракт](draft-session.md#проверки-сохранённого-кандидата) |
| Подготовка и подтверждение применения | `ApplySavedDraftHandler` | Под общей блокировкой проверяет исходную ревизию и сохранённый кандидат, формирует маскированный diff, после подтверждения повторяет обязательные проверки и проводит [журналируемое применение](draft-session.md#журналируемое-применение) в пределах доступного несетевого режима |
| `InspectRoutingRules` | `InspectRoutingRulesHandler` | Показывает [правила с названиями и идентификаторами](routing-import.md#названия-и-идентификаторы-правил) из метаданных менеджера поверх `ImportRoutingSchemeHandler.read()` и порта хранилища: привязка по семантическому ключу, позиции, признак и длина названия, причины отсутствия привязки; ничего не записывает |
| `AssignRuleIdentifiers` | `AssignRuleIdentifiersHandler` | Присваивает идентификаторы правилам без записи в метаданных: генерирует их подставляемой фабрикой `uuid4`, дописывает записи без названия и записывает раздел `rules` один раз только при изменениях |
| `ListRoutingRules` | `ListRoutingRulesHandler` | Показывает [группы правил для меню](routing-import.md#список-правил-для-меню) в фактическом порядке вместе с названиями и идентификаторами из метаданных, когда хранилище подключено и прочитано: отказ или отсутствие хранилища не отказывает списку, позиции назначений берутся из структурной сводки; ничего не записывает |
| `ListKeeneticDevices` | `ListKeeneticDevicesHandler` | Показывает [список устройств для меню](keenetic-state.md#список-устройств-для-меню) поверх `InspectKeeneticStateHandler.read()`: записи `ip/hotspot.host` в порядке источника с именем регистрации после проверки формата, назначением и ID политики, online по наблюдению, запретом доступа, наблюдаемым интерфейсом и сопоставлением с назначением сегмента; поля MAC, имён хостов, адресов и описаний политик не входят |

Сценарии используют переданные при сборке порты. Сценарии просмотра читают данные, команды метаданных сохраняют собственные файлы менеджера, а создание и отмена черновика обращаются к его хранилищу. Для `CheckInstalledXray` адаптер готовит приватные временные файлы и делегирует config test изолированному исполнителю. В поставке есть `IsolatedInstalledXray` с закрытой проверкой платформы, полномочий и закреплённого бинарника; его ограничения описаны в [контракте исполнителя](draft-session.md#изолированный-linux-исполнитель). Рабочие конфигурации и службы эта проверка не меняет. Доступность VPN проверяется отдельно.

## Граница с интерфейсом

Вызывающий код собирает адаптеры, получает ввод, создаёт команду и передаёт её
в `execute()`. Он же выбирает оформление результата: текст, таблицу или JSON.
Сценарий не получает терминальные потоки, функции ввода, подтверждения или
форматирования. Конкретные парсеры и источники передаются через
`application.ports`, реестры возможностей — через конструктор обработчика;
application импортирует доменные модели и собственные
контракты, domain не зависит от application, адаптеров или интерфейса.
Представления собираются из безопасной диагностики доменных моделей общими
помощниками `keenvpn.application.views`; ответы источников чтения состояния
Keenetic, конфигурации Xray и XKeen и существующей установки проверяются общим
`keenvpn.application.source_checks`: точный тип модели, повторная доменная
проверка и отдельные коды отказа без текста и цепочки исключения. Сводка
состояния читает те же источники по одному через `read_source` обработчика
конфигурации и `read_xray_process` с теми же кодами отказа; быстрая проверка
читает их теми же функциями сводки `read_summary_sources` и `build_status_summary`
и дополнительно инвентарь геобаз через `read_geo_databases`. Проверки
внутри данных результата описывает общий `keenvpn.application.checks`:
статусы словаря контракта, признак активной сетевой проверки и построители
проверок по уже прочитанным моделям.

`ConnectionLinkView`, `ConnectionProfileView`, `ProtocolSupportView`, `RouteExplanationView`,
`KeeneticPolicyResolutionView`, `KeeneticStateView`, `ProxyConfigView`, `InstallationView`, `StatusSummaryView`, `QuickCheckView`, `RoutingSchemeView`,
`ManagerMetadataStatusView`, `StoragePlacementImportView`, `RoutingRulesView`, `RuleIdentityAssignmentView` и `ErrorDetail` содержат безопасные данные и пояснения. Заранее заданное сообщение
ошибки и преобразование `to_dict()` относятся к контракту результата: они не добавляют ANSI-оформление,
заголовки меню или выравнивание для терминала. Отображение и сериализация одного
результата не требуют повторного выполнения сценария или чтения его источников.
Примеры с `getpass()` и `print()` ниже показывают именно вызывающий код.

## Результат

`execute(command)` возвращает `Result` и не вызывает исключений при ожидаемых
отказах. Поля результата:

| Поле | Значение |
| --- | --- |
| `contract_version` | Версия формата команд и результатов, сейчас `1` (`CONTRACT_VERSION`) |
| `operation_id` | Идентификатор вызова; по умолчанию случайная hex-строка |
| `command` | Имя команды: `inspect_connection_link`, `inspect_connection_profile`, `inspect_profile_link`, `inspect_protocol_support`, `explain_route`, `resolve_keenetic_policy`, `inspect_keenetic_state`, `inspect_proxy_config`, `inspect_connections`, `inspect_installation`, `inspect_status_summary`, `quick_check`, `import_routing_scheme`, `inspect_manager_metadata`, `import_storage_placement`, `inspect_draft`, `create_draft`, `update_draft`, `discard_draft`, `check_draft_baseline`, `check_draft_candidate`, `compare_draft`, `check_installed_xray`, `compare_saved_draft`, `check_saved_draft`, `inspect_menu_exit`, `inspect_routing_rules`, `assign_rule_identifiers`, `list_routing_rules` или `list_keenetic_devices` |
| `status` | `OperationStatus.SUCCEEDED` или `OperationStatus.FAILED` |
| `data` | Безопасное представление при успехе, иначе `None` |
| `error` | `ErrorDetail` при отказе, иначе `None` |

Успех всегда содержит данные без ошибки, отказ — ошибку без данных; другие
сочетания отклоняются конструктором. `result.succeeded` проверяет статус,
`result.to_dict()` возвращает JSON-совместимый словарь. Результаты и их
представления неизменяемы.

`ErrorDetail` содержит `category`, стабильный английский `code`, необязательное
уточнение `reason`, русский текст `message`, безопасный следующий шаг
`next_step` и записи [конфликта ревизий](#конфликт-ревизий) `conflicts`.
Текст задан заранее и не содержит
входных значений, фрагментов ссылки или сообщений внешних исключений.
Для обработки ошибки используйте `category` и `code`, а не текст.

| `ErrorCategory` | Когда возникает |
| --- | --- |
| `invalid_request` | Команда неверного типа или с полями неверных типов (`invalid_command`), либо другой версии контракта (`unsupported_contract_version`) |
| `invalid_input` | Введённое значение некорректно: ссылка, селектор протокола (`invalid_protocol_selector`) или движка (`invalid_engine_selector`), домен, IP, сочетание источников, идентификатор профиля, описание или выбранный ID политики; либо профиль с указанным ID отсутствует, либо выбранная политика не входит в текущие совпадения |
| `unsupported` | Значение корректно по форме, но не поддерживается: протокол, схема, режим безопасности, транспорт, параметр, версия формата профиля, движок или операция; смена уже записанного размещения хранилищ импортом |
| `source_failed` | Источник данных не смог выполнить запрос |
| `invalid_source_data` | Источник вернул данные, противоречащие контракту или модели |

`KeyboardInterrupt` и `SystemExit` не перехватываются.

### Безопасный следующий шаг

`error.next_step` — `NextStep` со стабильным кодом `code` (`NextStepCode`)
и заранее заданным русским текстом `message` из `NEXT_STEP_MESSAGES`, либо
`None`, если безопасного шага нет. Шаг только предлагает действие и ничего
не выполняет; он не содержит входных значений, адресов, фрагментов ссылок
и текста внешних исключений и никогда не предлагает прямой маршрут,
отключение защиты, kill-switch или автозапуска как исправление. Шаг выбирает
каталог контракта (`next_step_for`) по категории и коду: сначала
переопределение для пары в `CODE_NEXT_STEPS`, иначе шаг категории из
`CATEGORY_NEXT_STEPS`. Все три таблицы только для чтения, поэтому созданная
ошибка сериализуется одинаково на всём протяжении работы процесса. Интерфейсы
только показывают `next_step` и не вычисляют его сами.

| `NextStepCode` | Текст |
| --- | --- |
| `retry_input` | Исправьте введённое значение и повторите ввод. |
| `consult_documentation` | Значение корректно, но не поддерживается этой версией: сверьтесь с документацией поддерживаемых вариантов. |
| `check_source` | Проверьте доступность источника чтения и повторите попытку; настройки роутера при этом не менялись. |
| `inspect_source_data` | Проверьте данные источника вручную, ничего не изменяя: менеджер их не исправляет. |
| `retry_later` | Повторите операцию позже: её выполняет другая операция, настройки не менялись. |
| `open_view` | Откройте просмотр текущего состояния и сверьте его перед повторной попыткой; данные при этом не меняются. |
| `preserve_file` | Не перезаписывайте и не удаляйте файл: сохраните его копию и проверьте вручную по документации. |
| `update_interface` | Используйте интерфейс, совместимый с версией контракта установленного менеджера. |
| `review_draft` | Исправьте отмеченные ошибки в черновике и повторите проверку. |
| `recreate_draft` | Сверьте текущее состояние и создайте черновик заново: устаревший черновик не применяется, настройки роутера при этом не менялись. |

Шаг категории: `invalid_request` — шага нет; `invalid_input` — `retry_input`;
`unsupported` — `consult_documentation`; `source_failed` — `check_source`;
`invalid_source_data` — `inspect_source_data`. Переопределения по паре
«категория, код»:

| Категория и код | Шаг |
| --- | --- |
| `invalid_request` / `unsupported_contract_version` | `update_interface` |
| `invalid_request` / `invalid_command` | нет: дефект вызывающего кода, действия у пользователя нет |
| `source_failed` / `profile_library_busy` | `retry_later` |
| `source_failed` / `profile_revision_conflict`, `profile_write_unconfirmed` | `open_view` |
| `source_failed` / `profile_library_unsafe` | `preserve_file` |
| `invalid_source_data` / `invalid_profile_library` | `preserve_file` |
| `source_failed` / `metadata_store_busy` | `retry_later` |
| `source_failed` / `metadata_revision_conflict`, `metadata_write_unconfirmed`, `metadata_store_failed` | `open_view` |
| `invalid_source_data` / `invalid_metadata_store_result` | `open_view` |
| `source_failed` / `metadata_store_unsafe` | `preserve_file` |
| `invalid_source_data` / `invalid_stored_metadata` | `preserve_file` |
| `unsupported` / `storage_placement_mismatch` | `open_view` |
| `source_failed` / `draft_store_busy` | `retry_later` |
| `source_failed` / `draft_revision_conflict`, `draft_write_unconfirmed`, `draft_store_failed` | `open_view` |
| `invalid_source_data` / `invalid_draft_store_result` | `open_view` |
| `source_failed` / `draft_store_unsafe` | `preserve_file` |
| `invalid_source_data` / `invalid_stored_draft` | `preserve_file` |
| `unsupported` / `draft_exists`, `draft_mismatch` | `open_view` |
| `source_failed` / `draft_baseline_changed` | `recreate_draft`: повтор не поможет, устаревший черновик не применяется |
| `source_failed` / `draft_process_changed` | `open_view` |

Остальные коды, включая `metadata_store_unavailable`, `metadata_write_failed`,
`draft_store_unavailable`, `draft_write_failed`, `draft_baseline_unavailable`,
`invalid_draft_baseline_source`,
`manager_metadata_inconsistent`, `invalid_storage_placement`
и `storage_placement_unavailable`, получают шаг своей категории. Ни один шаг
отказа хранилищ метаданных и черновика не предлагает перезаписать или удалить файл.

В `to_dict()` шаг — ключ `next_step` внутри `error`: словарь `{"code", "message"}`
либо `null`. Ключ добавлен в версии контракта 1 как
[совместимое расширение](#версия-контракта-и-совместимость): отсутствие ключа
у более старого менеджера означает, что шага нет.

### Конфликт ревизий

Отказ из-за того, что состояние объекта разошлось с ожидаемым командой,
несёт в `error.conflicts` кортеж записей `Conflict(subject, expected, found,
source=None)`. Пустой кортеж — отказ не вызван конфликтом. Записи — только
стабильные коды: хешей, ревизий, токенов, путей, идентификаторов и значений
в них нет. Каждый объект встречается не больше одного раза, порядок задаёт
сценарий. Шаг выбирается по категории и коду, как у любого отказа: у
конфликтов черновика и метаданных — `open_view`, у расхождения источников
с исходными отпечатками — `recreate_draft`, у непрочитанного источника — шаг
кода отказа чтения.

| Поле | Значения |
| --- | --- |
| `subject` (`ConflictSubject`) | `draft` — сессия черновика; `metadata` — метаданные менеджера, `profile_library` — библиотека профилей, `source` — управляемый источник исходных отпечатков |
| `source` | Значение [`BaselineSource`](draft-session.md#исходные-отпечатки) у записи `source` либо `null` для источника, неизвестного этой версии; у `draft`, `metadata` и `profile_library` всегда `null` |
| `expected` (`ConflictState`) | Что ожидала команда: `present` — объект в известной ей ревизии, `absent` — объекта быть не должно, `unknown` — состояние не зафиксировано |
| `found` (`ConflictState`) | Что найдено: `present`, `absent`, `changed` — объект другой или другой ревизии (только при ожидаемом `present`), `unknown` — состояние не установлено |

Совпадения `present`/`present` и `absent`/`absent` записью конфликта не бывают.
Конструктор требует точных типов: строка или другое перечисление с теми же
значениями отклоняются. В `to_dict()` записи — список `conflicts` внутри
`error` со словарями `{"subject", "source", "expected", "found"}`; у отказа
без конфликта — пустой список. Русские подписи объектов и состояний для
интерфейсов — `CONFLICT_SUBJECT_LABELS`, `CONFLICT_STATE_LABELS` и
`UNKNOWN_SOURCE_LABEL`.

| Отказ | Запись конфликта |
| --- | --- |
| `source_failed` / `profile_revision_conflict` при подтверждении | `profile_library` с ожидаемым снимком `present` и результатом `unknown` |
| `unsupported` / `draft_exists` | `draft`: ожидалось `absent`, найдено `present` |
| `unsupported` / `draft_mismatch` | `draft`: ожидалось `present`, найдено `changed` |
| `source_failed` / `draft_revision_conflict` — токен ревизии команды устарел | `draft`: ожидалось `present`, найдено `changed` |
| `source_failed` / `draft_revision_conflict`, `metadata_revision_conflict` от хранилища при изменении | ожидалось `absent` — найдено `present`; ожидалась прочитанная ревизия — `present`, найдено `unknown`: хранилище сообщает только несовпадение ревизии |
| `source_failed` / `draft_revision_conflict` — черновика, который ожидала проверка актуальности, нет или он исчез за время проверки | `draft`: ожидалось `present`, найдено `absent` |
| `source_failed` / `draft_baseline_changed` | `source` по одной на источник перечня, где есть расхождение: изменился — `present`/`changed`; исчез — `present`/`absent`; появился — `absent`/`present`; не зафиксирован в черновике — `unknown`/найденное; не прочитан — зафиксированное/`unknown`; неизвестные этой версии записи раздела — одна запись `source: null`, `unknown`/`unknown` после известных |
| `source_failed` / `draft_baseline_unavailable`, `invalid_source_data` / `invalid_draft_baseline_source` при проверке актуальности | `source`: зафиксированное состояние / `unknown` у каждого непрочитанного источника |

Отказ хранилища с кодом конфликта при чтении записей не содержит: у чтения
нет ожидаемого состояния. Записи `source` возвращает только
[проверка актуальности черновика](#сессия-черновика), в порядке
`BaselineSource`. Конфликт хранилища сценарий переводит общей функцией
`revision_conflict(subject, expected)`.

### Версия контракта и совместимость

`contract_version` каждого результата — `CONTRACT_VERSION`, сейчас `1`.
Команда другой версии отклоняется отказом `invalid_request` /
`unsupported_contract_version` со шагом `update_interface`: интерфейс узнаёт
о несовместимости по номеру в результате или по этому отказу.

Совместимы и номер версии не меняют:

- новые необязательные ключи результатов, данных и ошибок, например `next_step`, `conflicts` и `DraftView.revision`;
- новые команды и сценарии;
- новые коды отказов внутри существующих категорий и новые коды шагов;
- новые значения `ConflictSubject`, `ConflictState` и `BaselineSource` в записях конфликта;
- новые значения вида назначения правила (`target_kind` сводки конфигурации Xray, `kind` в `RuleTargetView`), состояния позиции назначения `TargetPositionState` и причин импорта правил `ImportReason`, например `api` и `target_api`.

Клиент версии 1 игнорирует неизвестные ключи, а неизвестный код или значение
обрабатывает по `category`, показывает `message` и `next_step` и считает
отказ с непустым `conflicts` конфликтом. Неизвестный вид назначения,
состояние позиции или причину импорта он показывает как есть и не выводит
из них действие правила: действие несёт отдельное поле `action`.

Несовместимы и требуют версии 2: новая категория; переименование или удаление
ключа, кода или значения перечисления; смена категории кода; смена типа,
формата или смысла поля, в том числе формата токена ревизии; новое
обязательное поле существующей команды. Тест-снимок контракта фиксирует набор
ключей результата, ошибки и записи конфликта, категории, коды шагов, значения
перечислений конфликта и номер версии.

### Отказ чтения роутера

Источник, который читает файлы, запускает команду или запрашивает локальный
RCI на роутере, сообщает об отказе исключением `RouterReadError` из
`keenvpn.application.ports`. Его поле `failure` — значение `RouterReadFailure`,
текст заранее задан для каждого значения; пути, имена файлов, вывод команд,
адрес, тело ответа и текст системной ошибки в исключение не попадают,
цепочка `__context__` отсоединена.

| Код | Значение |
| --- | --- |
| `missing` | Файл, каталог или команда чтения отсутствуют |
| `permission_denied` | Нет прав на чтение или запуск команды |
| `unsafe` | Символическая ссылка в пути или объект неожиданного типа вместо файла или каталога |
| `too_large` | Данные превышают предел размера или числа файлов |
| `changed` | Файл или каталог изменились во время чтения |
| `io_error` | Ошибка ввода-вывода, запуска команды или сокета во время обмена |
| `timeout` | Команда или запрос не завершились за отведённое время |
| `exit_status` | Команда завершилась с неожиданным кодом возврата |
| `connection_failed` | Локальный интерфейс управления роутера не принял соединение |
| `http_status` | Код ответа RCI не 200, в том числе перенаправление |
| `invalid_response` | Ответ RCI оборван, нарушает протокол или не является строгим JSON-объектом в UTF-8 |
| `rci_error` | Ответ RCI содержит вложенный статус ошибки |

Ответ, который не удалось разобрать как документ своего формата, — отказ
чтения: источник не получил данных. Корректный документ с нарушенной
структурой записей — ошибка домена. Сценарии чтения конфигурации Xray
и XKeen, геобаз, процесса, политик и состояния Keenetic вызывают
источник через `read_source_checked` из `keenvpn.application.source_checks`:
`RouterReadError` даёт код `*_unavailable` своего источника с кодом отказа
в `reason`; ошибка домена, поднятая при разборе уже прочитанных данных внутри
источника (повреждённый JSON файла, текст не в UTF-8, неверный вывод `pidof`,
запись RCI неверной структуры), — код `invalid_*` этого источника с кодом
домена в `reason`. Любое другое
исключение — `*_unavailable` без уточнения. Следующий шаг по-прежнему
выбирается по категории и коду, а не по уточнению. Исходные отпечатки
черновика при создании и проверке актуальности читаются так же: отказ —
`draft_baseline_unavailable`, ошибка модели — `invalid_draft_baseline_source`. Источники, которые
бросают такие отказы, описаны в [источниках чтения роутера](router-sources.md).

### Статусы проверок

Проверки внутри данных результата используют общий словарь `CheckStatus`
контракта. Это не статус сценария: сценарий завершается `succeeded`
и может вернуть проверки с любым из четырёх статусов. Недоступная или
не выполненная проверка никогда не показывается `passed`; `not_checked`
и `unsupported` не приравниваются ни к успеху, ни к ошибке, а успешный
прямой маршрут или резерв не считается успешной проверкой VPN.

| `CheckStatus` | Подпись | Значение |
| --- | --- | --- |
| `passed` | успешно | Проверка выполнена и подтвердила ожидаемое |
| `failed` | ошибка | Проверка выполнена и обнаружила расхождение |
| `not_checked` | не проверено | Проверка не выполнялась: нет проб, нечего проверять или источник недоступен |
| `unsupported` | не поддерживается | Проверка не умеет оценить это значение или не реализована в этой версии |

Подписи заданы таблицей `CHECK_STATUS_LABELS` в `keenvpn.application.checks`
только для чтения; интерфейсы показывают их и не выводят статус из состояния
или кодов ошибок. Одна проверка — `CheckView(code, status, network, reason)`:
стабильный код проверки, статус точным типом `CheckStatus` (строка `"failed"`
или `OperationStatus.FAILED` отклоняются), признак `network` — требует ли
проверка сетевой пробы — и стабильный код причины `reason` либо `None`.
Значения источников, адреса и текст внешних исключений в проверку не входят.

Набор проверок результата — `ChecksView(active_network_check, items)`.
Признак `active_network_check` задаёт сценарий, а не интерфейс: без активной
проверки ни одна сетевая проверка (`network=True`) не может иметь статус
`passed` или `failed`, конструктор это отклоняет. Так результат с активной
проверкой отличим от пассивного просмотра по самому представлению, а пассивный
просмотр не может скрыто выполнить пробу и выдать её итог. Коды проверок
уникальны в наборе; `statuses` возвращает словарь «код → статус».

Построители текущей версии работают по уже прочитанным моделям и сетевых проб
не выполняют: `xray_process_check(observation)` — согласованность процесса
Xray и маркера; `geodata_references_check(state)` — разрешимость ссылок на
наборы геобаз; `vpn_reachability_not_checked()` — доступность VPN, всегда
`not_checked` с причиной `network_check_not_performed`. Их статусы и причины
описаны в [чтении существующей установки](installation.md#проверки-сводки).
Сводка состояния использует первый и третий построители для областей ядра
и доступности VPN; проверки остальных её областей описаны в [сводке
состояния](status-summary.md#области). `xray_config_check(config)` —
согласованность ссылок и тегов конфигурации Xray по структурной сводке
и `port_53_mode_check(init, port_exclude, port_proxying)` — согласованность
выбранного режима порта 53 со списками портов и флагами init; их статусы
и причины описаны в [быстрой проверке](quick-check.md#проверки). Общие
помощники `not_checked(code, network, reason)` и `first_source_error(values)`
дают невыполненную проверку и первый отказ источника в порядке чтения; ими
пользуются сводка и быстрая проверка.

В `to_dict()` набор — словарь `{"active_network_check": bool, "items": [...]}`,
каждая проверка — `{"code", "status", "network", "reason"}`. Других полей
у проверки нет: этап наблюдения (DNS, транспорт, туннель, запрос к ресурсу)
и факт VPN либо DIRECT в текущем контракте не представлены, а статусов ровно
четыре. Словарь добавлен в версии контракта 1 как совместимое расширение
внутри `data`; тест-снимок контракта фиксирует его значения.

Идентификатор вызова можно задать своей функцией `operation_ids`
в конструкторе обработчика, например для воспроизводимых тестов.

## Проверка ссылки подключения

Ссылка передаётся как `SecretValue` со строкой, поэтому `repr()` команды её
не показывает. Другой тип ссылки или значения внутри — `invalid_request` /
`invalid_command`.
Обработчик получает парсер как параметр; для Trojan используется
`keenvpn.adapters.trojan_uri.TrojanLinkParser`.

```python
from getpass import getpass

from keenvpn.adapters.trojan_uri import TrojanLinkParser
from keenvpn.application.connections import InspectConnectionLink, InspectConnectionLinkHandler
from keenvpn.domain.connection import SecretValue

handler = InspectConnectionLinkHandler(TrojanLinkParser())
result = handler.execute(InspectConnectionLink(SecretValue(getpass("Ссылка подключения: "))))
if result.succeeded:
    print(result.data.protocol, result.data.transport)
else:
    print(result.error.category.value, result.error.code, result.error.message)
```

При успехе `data` — `ConnectionLinkView` с полями `protocol`, `security`,
`transport` и признаками наличия `has_sni`, `has_host`, `has_fingerprint`,
`has_name`. Адрес, порт, пароль, путь и прочие значения в результат не входят,
разобранная модель подключения в нём не сохраняется.

Отказ `TrojanLinkParser` передаёт коды [разбора Trojan URI](trojan-uri.md):
`invalid_uri` становится категорией `invalid_input`, `unsupported_uri` —
`unsupported`; `reason` и `message` сохраняются. Схема, отличная от `trojan`,
тоже даёт `unsupported`.

Парсер — любой объект с методом `parse(link) -> TrojanConnection`, который
сообщает об отказе исключением `keenvpn.application.ports.ConnectionLinkRejected`
с видом `LinkRejection.INVALID` или `LinkRejection.UNSUPPORTED`, непустым кодом
и безопасным текстом. Любое другое исключение парсера заменяется ошибкой
`source_failed` / `connection_parser_failed`. Отказ неизвестного вида даёт
`invalid_source_data` / `invalid_parser_rejection`, возврат не модели
подключения — `invalid_source_data` / `invalid_connection_model`.

## Объяснение маршрута

`ExplainRoute` принимает либо строку назначения `destination` из общего
ввода меню — домен, отдельный адрес или домен с адресами через пробел,
которую разбирает [`destination_context`](routing-explanation.md#строка-назначения), —
либо те же именованные предположения, что и
[`RoutingContext`](routing-explanation.md#входные-предположения): `domain`,
`domain_source`, `ips`, `ip_source`. Строка назначения не сочетается
с типизированными полями. Значения считаются приватными, `repr()` команды
их скрывает.

Тип полей проверяется до разбора значений: `destination` и `domain` — `str`
или `None`, источники — только `DomainSource` и `IPSource`, `ips` — tuple
строк или `None`. В отличие от `RoutingContext`, list не принимается.
Нарушение типа и сочетание `destination` с типизированными полями —
`invalid_request` / `invalid_command`; некорректное по смыслу значение
правильного типа, включая строку назначения, — `invalid_input` с кодом
домена (`invalid_destination`, `invalid_domain`, `invalid_ip_or_cidr`,
`invalid_routing_context`) и шагом «исправьте значение». Источники
при этом не читаются.

Обработчик строится одним из двух способов:

- `ExplainRouteHandler(policies, geodata)` — `policies` — объект с методом
  `current_routing_policy() -> RoutingPolicy`; отказ — `source_failed` /
  `routing_policy_unavailable`, не модель — `invalid_source_data` /
  `invalid_routing_policy`;
- `ExplainRouteHandler.from_import(routing, store, geodata)` — политика
  импортированной схемы действующей конфигурации Xray: `routing` —
  `ImportRoutingSchemeHandler`, `store` — порт `ManagerMetadataStore` либо
  `None`. Источники Xray и XKeen читаются один раз обработчиком конфигурации
  прокси в его порядке и с его кодами, схема строится `import_models()`,
  позиции назначений берутся из структурной сводки тех же моделей,
  метаданные читаются одним чтением хранилища, если оно передано, —
  тем же общим чтением `read_scheme_identity`, что у списка правил. Коды
  отказов — коды сценариев `inspect_proxy_config`, `import_routing_scheme`
  (`routing_import_failed`) и привязки (`rule_binding_failed`); отсутствие
  метаданных и отказ хранилища — состояния `metadata_state`, как
  у [списка правил](#список-правил-для-меню). Ничего не записывается.

`geodata` в обоих случаях необязателен — объект с методом
`match(condition, values) -> GeoMatch` с тем же контрактом, что
у `geo_matcher` в `explain_route`. Без него условия GeoIP/GeoSite дают
`unknown`, а не отсутствие совпадения; реализации источника членства
в репозитории нет.

```python
from keenvpn.application.routing import ExplainRoute, ExplainRouteHandler
from keenvpn.domain.routing import DomainCondition, RoutingAction, RoutingRule
from keenvpn.domain.routing_explanation import DomainSource
from keenvpn.domain.routing_policy import FinalRoutingRule, RoutingPolicy


class FixedPolicy:
    def current_routing_policy(self):
        return RoutingPolicy(
            (RoutingRule(DomainCondition("example.test"), RoutingAction.VPN),),
            FinalRoutingRule(RoutingAction.DIRECT),
        )


result = ExplainRouteHandler(FixedPolicy()).execute(
    ExplainRoute(domain="example.test", domain_source=DomainSource.DESTINATION)
)
assert result.data.selection.action == "VPN"
```

Сначала проверяются предположения; при ошибке источник правил не вызывается.
При успехе `data` — `RouteExplanationView`: признак `preliminary`, источники
имени и адресов, число адресов `ip_count`, ограничения `assumptions`, шаги
`steps`, выбор `selection`, итог `outcome` и, для политики из импортированной
схемы, `scheme`, `metadata_state` и `metadata_error`. Каждый шаг содержит
позицию в политике `index`, тип условия, признаки `enabled` и `protected`,
действие, результат, машинный `reason_code` (например `domain`, `disabled`,
`geodata_missing`), текст причины, безопасные признаки базы, а также
`group_index` (индекс правила Xray в действующей части) и `offset` (позиция
в группе) по схеме и идентичность правила `has_id`, `rule_id`, `has_name`,
`name` из метаданных. Название — пользовательский текст после проверки
`valid_rule_name`; интерфейс выводит его только через свой фильтр.
Значения доменов, IP, категорий, ссылок и версий баз, как и введённая
строка назначения, в представление не входят.

`outcome` (`RouteOutcome`) различает четыре состояния, ни одно не выводится
из другого:

| Итог | Смысл | `steps` и `selection` |
| --- | --- | --- |
| `rule` | Совпало обычное правило | шаги до совпадения; выбор с позицией, идентичностью и назначением |
| `final` | Все включённые условия не совпали, действует финальное правило | все шаги и шаг финального правила; `selection.is_final` |
| `unknown` | Первое неизвестное условие остановило расчёт | шаги до него; `selection=None` — это не отказ и не выбор BLOCK |
| `policy_absent` | Политика импортированной схемы не собрана | шагов нет, `selection=None`; причины — в `scheme.reasons` |

`selection` дополнительно содержит `target` (`RuleTargetView` назначения
группы из представления схемы), `target_position_state`
(`TargetPositionState`, как у списка правил) и `target_position`
(`XrayPositionView` при `resolved`); скрытый как небезопасный тег позицию
не теряет. `scheme` — `RouteSchemeView(routing_part, read_only, reasons,
group_count, rule_count, policy_present, api_service_group_count)`; последнее
поле — число [служебных правил API](routing-import.md#обработчик-api-xray):
в политику они не входят, расчёт их не проверяет и шагов они не дают,
а позиции шагов и выбора указывают группы схемы с учётом пропуска. У обработчика поверх порта
`RoutingPolicySource` поля схемы, метаданных, групп и назначения пустые.
`CONTRACT_VERSION` не менялась: поля только добавлены.

Пример поверх импортированной схемы с искусственными источниками:

```python
from keenvpn.application.proxy_config import InspectProxyConfigHandler
from keenvpn.application.routing import ExplainRoute, ExplainRouteHandler, RouteOutcome
from keenvpn.application.routing_import import ImportRoutingSchemeHandler
from keenvpn.domain.config_document import ConfigDocument
from keenvpn.domain.xkeen_config import XKeenList, XKeenListName, XKeenSettings, parse_xkeen_init
from keenvpn.domain.xray_config import XrayConfigSet


class FixedSources:
    def current_xray_config(self):
        return XrayConfigSet((
            ConfigDocument("04_outbounds.json", b'{"outbounds": [{"tag": "proxy-out", "protocol": "trojan"}, '
                           b'{"tag": "direct", "protocol": "freedom"}]}'),
            ConfigDocument("05_routing.json", b'{"routing": {"rules": [{"type": "field", "domain": ["domain:example.test"], '
                           b'"outboundTag": "direct"}, {"type": "field", "network": "tcp,udp", "outboundTag": "proxy-out"}]}}'),
        ))

    def current_xkeen_settings(self):
        return XKeenSettings(ConfigDocument("xkeen.json", b'{"xkeen": {"killswitch": "on"}}'))

    def current_xkeen_init(self):
        return parse_xkeen_init(b'start_auto="on"\nproxy_dns="off"\nproxy_router="off"\nipv6_support="on"\n')

    def current_xkeen_list(self, name):
        return XKeenList(name, b"")


sources = FixedSources()
routing = ImportRoutingSchemeHandler(InspectProxyConfigHandler(sources, sources, sources, sources))
handler = ExplainRouteHandler.from_import(routing, None)

data = handler.execute(ExplainRoute(destination="sub.example.test")).data
assert data.outcome is RouteOutcome.RULE
assert (data.selection.index, data.selection.group_index, data.selection.action) == (0, 0, "DIRECT")
assert (data.selection.target.tag, data.selection.target_position.index) == ("direct", 1)

data = handler.execute(ExplainRoute(destination="other.test")).data
assert data.outcome is RouteOutcome.FINAL and data.selection.action == "VPN"

data = handler.execute(ExplainRoute(destination="198.51.100.7")).data
assert data.outcome is RouteOutcome.UNKNOWN and data.selection is None  # Видимость имени неизвестна.
assert "example.test" not in str(data.to_dict()) and "198.51.100.7" not in str(data.to_dict())
print(handler.execute(ExplainRoute(destination="a b")).error.code)  # invalid_destination
```

| Ситуация | Категория и код |
| --- | --- |
| Некорректные предположения | `invalid_input`: `invalid_routing_context`, `invalid_domain` или `invalid_ip_or_cidr` |
| Источник правил вызвал исключение | `source_failed` / `routing_policy_unavailable` |
| Источник вернул не `RoutingPolicy` | `invalid_source_data` / `invalid_routing_policy` |
| Источник геоданных вызвал исключение | `source_failed` / `rule_matcher_failed` |
| Неверный ответ источника геоданных или подмена метаданных базы | `invalid_source_data` / `invalid_geodata_result` или `geodata_database_mismatch` |

Текст и цепочка исключений источников в результат не попадают.

## Просмотр профиля по ID

`InspectConnectionProfile` принимает `profile_id` типа `uuid.UUID`.
Обработчик `InspectConnectionProfileHandler` получает порт
`ConnectionProfileSource.get_profile(profile_id) -> ConnectionProfile | None`.
Источник возвращает готовую [модель профиля](connection-profile.md), `None`
при отсутствии или вызывает исключение при сбое. Источник не должен менять
профиль или конфигурацию при чтении.

После проверки команды и версии контракта обработчик отклоняет нулевой UUID,
затем ровно один раз обращается к источнику. Сначала он проверяет тип оболочки
и идентичности, затем номер версии: целое число не меньше 1, кроме `bool`.
Неизвестная положительная версия сразу даёт `unsupported`, без проверки
остальных полей по правилам v1 или сравнения ID. Только для версии `1`
проверяются общие поля, соответствие протокола параметрам и совпадение
полученного ID с запрошенным. Сам просмотр не определяет
поддержку протокола движком и не валидирует его настройки.

Повторная проверка использует явную доменную функцию `validate_profile`.
Она не вызывает хуки создания моделей, не нормализует поля и не заменяет
объекты источника.

При успехе `ConnectionProfileView` содержит только `profile_id` (строка),
`protocol`, `format_version` и `has_name`. Модель, имя и параметры подключения
недостижимы из результата; диагностика параметров не вызывается. Исходный
профиль не меняется, новый ID не создаётся. Представление одного результата
в тексте и JSON не вызывает источник повторно.

```python
from uuid import UUID

from keenvpn.application.profiles import InspectConnectionProfile, InspectConnectionProfileHandler
from keenvpn.domain.connection import SecretValue, TrojanConnection
from keenvpn.domain.profile import ConnectionProfile, ProfileIdentity

profile_id = UUID("c0000000-0000-4000-8000-000000000001")
profile = ConnectionProfile(
    ProfileIdentity(profile_id, "Пример профиля", "trojan"),
    TrojanConnection("vpn.example.test", 443, SecretValue("TEST_ONLY_PASSWORD"), "/"),
)


class FixedProfiles:
    def get_profile(self, requested_id):
        return profile if requested_id == profile.identity.profile_id else None


result = InspectConnectionProfileHandler(FixedProfiles()).execute(InspectConnectionProfile(profile_id))
assert result.data.profile_id == str(profile_id)
assert result.data.protocol == "trojan"
```

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды/ID | `invalid_request` / `invalid_command` |
| Неверная версия команды | `invalid_request` / `unsupported_contract_version` |
| Нулевой UUID | `invalid_input` / `invalid_profile_id` |
| Профиль отсутствует | `invalid_input` / `profile_not_found` |
| Исключение источника | `source_failed` / `profile_source_failed` |
| Объект другого типа или подкласс `ConnectionProfile` | `invalid_source_data` / `invalid_profile_model`; `reason=None` |
| Неверный тип `identity`, включая подкласс `ProfileIdentity` | `invalid_source_data` / `invalid_profile_model`; `reason=invalid_profile_identity` |
| Ошибка доменной проверки структуры профиля | `invalid_source_data` / `invalid_profile_model`; доменная причина передаётся в `reason` |
| Источник вернул другой ID | `invalid_source_data` / `profile_id_mismatch` |
| Неизвестная положительная версия профиля | `unsupported` / `unsupported_profile_format_version` |

Если повреждённая структура вызывает ошибку без доменной причины,
обработчик возвращает `invalid_source_data` / `invalid_profile_model`
с `reason=None`. Методы подклассов профиля при проверке не вызываются.
Текст и цепочка внешних исключений в результат не попадают. `KeyboardInterrupt`
и `SystemExit` проходят наружу. Ошибка источника, отсутствие и несовместимый
формат не превращаются в успешный просмотр.

## Библиотека профилей

`application.profile_library.ProfileLibraryHandler` получает порт
`ProfileLibrary` с чтением по UUID, снимком библиотеки и созданием записи
по ревизии. Для добавления нужна [фабрика](connection-profile.md#сборка-через-реестр).
Для каждого диалога создаётся отдельный обработчик.

- `inspect()` возвращает `list_profiles` со списком безопасных
  `ConnectionProfileView`. Просмотр и подготовка отклоняют снимки без ревизии,
  повторы UUID, неверные типы и неизвестные версии. Чтение Xray не заполняет библиотеку.
- `prepare(link)` принимает строку из закрытого поля, готовит профиль и
  запоминает его с ревизией в памяти. В `add_profile_link` возвращается
  `ProfileAddition`. В `to_dict()` видны действие `add_to_library`,
  безопасный профиль, счётчики `before`, `after` и `activate=false`.
  Имя, пароль, ссылка и ревизия в представление не попадают.
- `confirm(preview, confirmed=True)` принимает только тот же объект
  предпросмотра. Любая попытка подтверждения или новый ввод делают старый
  предпросмотр недействительным. При отмене интерфейс может закрыть диалог,
  освободив обработчик. После [записи и повторного чтения](connection-profile.md#приватная-библиотека-на-data)
  обработчик сверяет идентичность и все поля параметров, включая секретные.
  При совпадении возвращается `ConnectionProfileView` с тем же UUID.

Неверное подтверждение даёт `invalid_command`. Отказы разбора сохраняют
коды фабрики. Достижение заданного интерфейсом предела `max_profiles`
даёт `unsupported / profile_list_limit`. Если нет поддержки атомарного
переименования без замены, предварительная проверка возвращает
`unsupported / profile_atomic_unavailable`. Недоступность DATA даёт
`profile_library_unavailable`, ошибка записи до публикации — `profile_write_failed`
(в том числе `reason=no_space`). При `profile_write_unconfirmed` проверьте
наличие UUID до повтора. При `profile_revision_conflict` требуется новый
предпросмотр. Сценарий не выполняет сетевую пробу и не включает профиль.

## Сверка и правка профиля

`ProfileEditHandler` получает `EditableLibrary` и `ProfileReader`.
`inspect()` читает каталог и снимок Xray. Для подключённого движка
переключения необходим порт `SnapshotAssignment`. С исходным портом
`ProfileLibrary` без `EditableLibrary` или с движком без сверки по снимку
в меню остаётся просмотр без редактора. Для привязанных профилей
`compare` отдельно сравнивает библиотеку и выходы с
[точкой сверки](connection-profile.md#точка-сверки-и-возврат-правки).
В `Reconciliation` попадают UUID, состояние, номера выходов, имена
изменённых полей и признаки правил и группы. Фактическое назначение и
выбор контроллера запрашиваются отдельно через `ProfileSwitchHandler`.
Сценарий не сопоставляет записи по именам или позиции в списке.

- `prepare_edit` принимает строку последнего отчёта, ключ поля и новое значение.
  `prepare_transfer` готовит импорт или обновление из Xray. Аргумент
  `partner` задаёт второй совместимый выход при импорте, `keep_both`
  сохраняет отдельную копию при обновлении. Проверка перед подготовкой
  выявляет устаревшую строку или ревизию.
- `EditPreview` описывает направление, UUID, номера и поля без значений.
  Черновик живёт в памяти. `cancel()` сбрасывает его.
  `confirm(preview, confirmed=True)` принимает только тот же объект один раз,
  повторно сверяет источники под блокировкой и проверяет результат чтения.
  Успех возвращает `None`, отказ — `EditIssue` или `ErrorDetail`.
- При `profile_revision_conflict` требуется новая сверка. В записи конфликта
  различаются библиотека и части Xray. Для Xray уточнение `xray_changed`
  означает смену ревизии, `xray_unavailable` — отказ повторного чтения.
  Управление профилями не входит в перечень файлов черновика. Для него
  выводится уточнение `profile_control_changed` или `profile_control_unavailable`
  без записи конфликта файла. При
  `profile_edit_pending` вызов `prepare_recovery()` проверяет журнал и готовит
  отдельный предпросмотр возврата. Журнал переключения проверяется независимо.
  Незавершённое переключение блокирует изменение библиотеки
  с кодом `profile_recovery_pending`.

## Проверка сборки профиля из ссылки

`InspectProfileLink` принимает `identity: ProfileIdentity` и `link: SecretValue`.
`InspectProfileLinkHandler` получает
[`ConnectionProfileFactory`](connection-profile.md#сборка-через-реестр).
Порядок: тип команды → версия контракта → типы полей → идентичность и версия
профиля → зарегистрированный парсер → общая структура полученного профиля.
Неверная команда возвращает `invalid_request / invalid_command`, другая версия
контракта — `invalid_request / unsupported_contract_version`.
Отказы фабрики возвращаются через её `ErrorDetail`; непредвиденный сбой —
`source_failed / profile_preparation_failed`. Прерывания проходят наружу.

Успех содержит тот же `ConnectionProfileView`, что и просмотр по ID:
`profile_id`, `protocol`, `format_version`, `has_name`. Имя, URI и параметры
в результат не попадают. Сценарий не сохраняет профиль и не вызывает
источник профилей; ID и имя задаёт вызывающий код. Успех означает только
сборку модели в памяти, без сетевой проверки VPN.

```python
from uuid import UUID

from keenvpn.adapters.protocols import bundled_protocols
from keenvpn.application.profile_preparation import ConnectionProfileFactory
from keenvpn.application.profiles import InspectProfileLink, InspectProfileLinkHandler
from keenvpn.domain.connection import SecretValue
from keenvpn.domain.profile import ProfileIdentity

identity = ProfileIdentity(UUID("c0000000-0000-4000-8000-000000000001"), "Пример", "trojan")
handler = InspectProfileLinkHandler(ConnectionProfileFactory(bundled_protocols()))
result = handler.execute(InspectProfileLink(identity, SecretValue(
    "trojan://TEST_ONLY_PASSWORD@vpn.example.test:443?security=tls&type=ws#URI-name"
)))
assert result.succeeded
assert result.data.profile_id == str(identity.profile_id)
assert result.data.has_name is True
```

`InspectConnectionLink` возвращает подробности формата Trojan (`ConnectionLinkView`).
В обоих сценариях поставляемый Trojan разбирает `TrojanLinkParser`.
Фабрика преобразует отказ только точного типа `ConnectionLinkRejected`;
подкласс заменяется `source_failed / profile_preparation_failed` без вызова
его `__str__`. Контракт `InspectConnectionLink` допускает подклассы этого отказа.
Общая сборка профиля не ветвится по имени протокола.

## Определение политики Keenetic

`ResolveKeeneticPolicy` принимает `description` — описание политики, которое
видит пользователь роутера, например `xkeen`, — и необязательный
`selected_policy_id`. Описание считается приватным значением, `repr()` команды
его скрывает. Обработчик `ResolveKeeneticPolicyHandler` получает порт
`KeeneticPolicySource.current_policies() -> KeeneticPolicySet` и обращается
к нему ровно один раз для корректной команды. Источник не должен менять
политики при чтении.

Порядок: тип команды и полей → версия контракта → формат описания
и выбранного ID → чтение источника → проверка списка → сопоставление
по правилам [модели политик](keenetic-policies.md). Описание и выбранный ID
проверяются до обращения к источнику.

При успехе `data` — `KeeneticPolicyResolutionView` с полями `outcome`,
`policy_id`, `candidates`, `policy_count` и `selected_by_user`. Исходы
`missing` и `ambiguous` — успешные результаты с `policy_id = None`: это
состояние роутера, а не отказ сценария. Сценарий не подставляет первую
политику и не создаёт отсутствующую. Чтобы завершить выбор при `ambiguous`,
вызывающий код показывает `candidates`, получает решение пользователя
и повторяет команду с `selected_policy_id`; сценарий заново читает источник
и принимает только ID из текущих совпадений. Описания политик в результат
не входят.

```python
from keenvpn.application.keenetic_policies import ResolveKeeneticPolicy, ResolveKeeneticPolicyHandler
from keenvpn.domain.keenetic_policy import KeeneticPolicy, KeeneticPolicySet


class FixedPolicies:
    def current_policies(self):
        return KeeneticPolicySet((
            KeeneticPolicy("Policy0", "NoVPN"), KeeneticPolicy("Policy2", "xkeen"),
        ))


handler = ResolveKeeneticPolicyHandler(FixedPolicies())
result = handler.execute(ResolveKeeneticPolicy("xkeen"))
assert result.succeeded
assert result.data.outcome == "resolved"
assert result.data.policy_id == "Policy2"
assert handler.execute(ResolveKeeneticPolicy("VPN")).data.outcome == "missing"
```

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды, описания или выбранного ID | `invalid_request` / `invalid_command` |
| Неверная версия команды | `invalid_request` / `unsupported_contract_version` |
| Недопустимое описание для поиска | `invalid_input` / `invalid_policy_description` |
| Выбранный ID недопустимого формата | `invalid_input` / `invalid_policy_id` |
| Выбранный ID не входит в текущие совпадения | `invalid_input` / `policy_selection_mismatch` |
| Источник поднял `RouterReadError` | `source_failed` / `keenetic_policies_unavailable`; [код отказа чтения](#отказ-чтения-роутера) в `reason` |
| Источник поднял `KeeneticPolicyError` при разборе ответа | `invalid_source_data` / `invalid_keenetic_policies`; доменная причина в `reason` |
| Источник вызвал другое исключение | `source_failed` / `keenetic_policies_unavailable`; `reason=None` |
| Источник вернул не `KeeneticPolicySet`, включая подкласс | `invalid_source_data` / `invalid_keenetic_policies`; `reason=None` |
| Список повреждён после создания | `invalid_source_data` / `invalid_keenetic_policies`; доменная причина в `reason` |

Текст и цепочка исключений источника в результат не попадают, `KeyboardInterrupt`
и `SystemExit` проходят наружу. Успешное определение ID подтверждает только
совпадение описания в прочитанном списке, а не разрешённые подключения
политики, назначения устройств или работу VPN.

## Чтение состояния Keenetic

`InspectKeeneticState` читает политики, настройки hotspot, реестр регистраций
и наблюдаемое состояние клиентов через четыре раздельных порта и собирает
[состояние Keenetic](keenetic-state.md). Источники вызываются по одному разу
в фиксированном порядке; отказ или некорректный ответ любого из них завершает
сценарий отдельным кодом без частичного результата. `KeeneticStateView`
содержит технические ID политик и интерфейсов сегментов, назначения сегментов
с запретом доступа и счётчики записей, регистраций и наблюдений. Записи разных
источников сопоставляются только по MAC и не объединяются по имени, IP или
наблюдаемому интерфейсу; записи без пары видны в счётчиках `without_device_count`.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Источник поднял `RouterReadError` | `source_failed` / `keenetic_policies_unavailable`, `keenetic_hotspot_unavailable`, `keenetic_registrations_unavailable`, `keenetic_runtime_unavailable`; [код отказа чтения](#отказ-чтения-роутера) в уточнении |
| Источник поднял ошибку домена при разборе ответа | `invalid_source_data` / `invalid_keenetic_policies`, `invalid_keenetic_hotspot`, `invalid_keenetic_registrations`, `invalid_keenetic_runtime` с кодом домена в уточнении |
| Источник вызвал другое исключение | `source_failed` / тот же код `*_unavailable` без уточнения |
| Источник вернул объект другого типа или повреждённую модель | `invalid_source_data` / `invalid_keenetic_policies`, `invalid_keenetic_hotspot`, `invalid_keenetic_registrations`, `invalid_keenetic_runtime` |
| Источники не удалось согласовать | `invalid_source_data` / `keenetic_state_inconsistent` |

Поля представления, правила сопоставления и пример с искусственными источниками
описаны в [чтении состояния Keenetic](keenetic-state.md#прикладной-сценарий).

## Список устройств для меню

`ListKeeneticDevices` показывает записи устройств списком для пункта меню
«Список, поиск, текущие назначения».
`ListKeeneticDevicesHandler(keenetic)` принимает `InspectKeeneticStateHandler`
и читает четыре источника его методом `read()` с теми же порядком и кодами
отказов; частичного результата нет. `DeviceListView` содержит технические ID
политик, назначения сегментов, счётчики и кортеж `devices` в порядке
`ip/hotspot.host`: позиция записи, имена регистраций `known/host` того же MAC
после проверки формата, сохранённое назначение с ID политики и признаком её
наличия в списке политик, online по наблюдению с причиной неизвестного
состояния, запрет доступа, признаки «только просмотр» и «MAC повторяется»,
наблюдаемый интерфейс и сопоставление с назначением сегмента по его
техническому ID; ID интерфейса показывается только при совпадении
с назначением сегмента того же чтения, иначе скрыт. Имя регистрации —
пользовательский текст, доступный в полях `name` и `registration_names` после
проверки формата. MAC в этих именах маскируется при показе в меню. Отдельные
поля MAC, имён хостов, адресов и описаний политик в представление не входят;
состав сегмента и действующая
политика устройства не вычисляются. Ничего не записывается, успех не
подтверждает маршрут клиента или работу VPN.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Отказ, некорректный ответ или несогласованность источников Keenetic | коды сценария `inspect_keenetic_state` без изменения |
| Список не удалось собрать из прочитанного состояния | `invalid_source_data` / `device_list_inconsistent` |

Поля представления и пример с искусственными источниками описаны
в [списке устройств для меню](keenetic-state.md#список-устройств-для-меню).

## Чтение конфигурации Xray и XKeen

`InspectProxyConfig` читает части конфигурации Xray, `xkeen.json`, параметры
init XKeen и три списка портов и адресов через четыре раздельных порта и собирает
[конфигурацию прозрачного прокси](proxy-config.md). Источники вызываются по одному
разу в фиксированном порядке; отказ или некорректный ответ любого из них завершает
сценарий отдельным кодом без частичного результата. `ProxyConfigView` содержит
ревизии частей, позиции, теги после проверки формата и известные протоколы
inbound/outbound, балансировщики с `fallbackTag`, число правил, ссылки между
тегами с позициями целей, статус kill-switch, статусы флагов init, счётчики
списков и раздельные факты по порту 53; скрытое значение — `None` с признаком
`*_known`. Init читается как данные, команды XKeen не вызываются, вывод
о фактическом перехвате DNS не делается.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Источник вызвал исключение | `source_failed` / `xray_config_unavailable`, `xkeen_settings_unavailable`, `xkeen_init_unavailable`, `xkeen_port_exclude_unavailable`, `xkeen_port_proxying_unavailable`, `xkeen_ip_exclude_unavailable`; для `RouterReadError` уточнение — [код отказа чтения](#отказ-чтения-роутера), для остальных исключений уточнения нет |
| Источник вернул объект другого типа, повреждённую модель или список с другим именем либо поднял ошибку домена при разборе прочитанных данных | `invalid_source_data` / `invalid_xray_config`, `invalid_xkeen_settings`, `invalid_xkeen_init`, `invalid_xkeen_port_exclude`, `invalid_xkeen_port_proxying`, `invalid_xkeen_ip_exclude` с кодом домена в уточнении |
| Модели не удалось собрать | `invalid_source_data` / `proxy_config_inconsistent` |

Поля представления, правила разбора и пример с искусственными источниками
описаны в [чтении конфигурации Xray и XKeen](proxy-config.md#прикладной-сценарий).

## Список подключений

`InspectConnections` показывает outbound и балансировщики Xray одним списком
для пункта меню «Список и карточка подключения».
`InspectConnectionsHandler(proxy)` принимает `InspectProxyConfigHandler`
и читает источники его методом `read()` с теми же порядком и кодами отказов;
список строится из той же безопасной сводки, что у `InspectProxyConfig`.
`ConnectionsView` содержит счётчики частей, outbound, балансировщиков,
повторов тегов и скрытых тегов и кортеж `connections`: сначала все outbound
в порядке частей и индексов сводки, затем все балансировщики. У outbound —
позиция, тег после проверки формата и известный протокол; у балансировщика —
позиция, тег, селекторы, число совпадений, `fallbackTag` с разрешимостью
и позицией цели и известная стратегия. Скрытое значение — `None` с признаком
`*_known`; два outbound со скрытыми тегами различаются только позицией.
Вид действия outbound не выводится: по одному протоколу без разрешателя
импорта правил его нельзя определить безопасно. Адреса серверов, порты,
идентификаторы, пароли, SNI, пути и ссылки не читаются, разбор ссылок
не выполняется, поля настроек outbound не учитываются даже по именам.
Успех не подтверждает доступность подключений.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Отказ или некорректный ответ источника Xray или XKeen | коды сценария `inspect_proxy_config` без изменения |

Поля представления и пример с искусственными источниками описаны
в [списке подключений](proxy-config.md#список-подключений).

## Чтение существующей установки

`InspectInstallation` объединяет четыре области чтения для первого шага мастера:
обработчики `InspectKeeneticStateHandler` и `InspectProxyConfigHandler` дают
модели через метод `read()`, порты `GeoDatabaseSource` и `XrayProcessSource` —
инвентарь файлов GeoIP и GeoSite и наблюдение процесса Xray. Ссылки `geoip:`,
`geosite:` и `ext:` из правил маршрутизации и DNS сопоставляются с найденными
файлами по правилам загрузчика Xray; расхождение процесса и маркера готовности —
отдельное состояние, а не работающий VPN. Источники читаются по одному разу
в фиксированном порядке; отказ любого из них завершает сценарий кодом этой
области без частичного результата. `InstallationView` содержит `keenetic`,
`proxy`, `geodata`, `xray_process` и `checks` — пассивные [проверки](#статусы-проверок)
по прочитанным данным с выключенным признаком активной сетевой проверки; коды
наборов геобаз, домены, адреса, MAC и имена устройств в него не входят.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Отказ или некорректный ответ источника Keenetic, Xray или XKeen | коды сценариев `inspect_keenetic_state` и `inspect_proxy_config` без изменения |
| Источник геобаз или процесса вызвал исключение | `source_failed` / `geo_databases_unavailable`, `xray_process_unavailable`; для `RouterReadError` уточнение — [код отказа чтения](#отказ-чтения-роутера) |
| Источник вернул объект другого типа или повреждённую модель либо поднял ошибку домена при разборе прочитанных данных | `invalid_source_data` / `invalid_geo_databases`, `invalid_xray_process` с кодом домена в уточнении |
| Инвентарь и ссылки не удалось собрать | `invalid_source_data` / `installation_inconsistent` |

Поля представления, правила разбора ссылок, состояния процесса и пример
с искусственными источниками описаны в [чтении существующей установки](installation.md).

## Сводка состояния по областям

`InspectStatusSummary` даёт раздельные состояния ядра Xray, перехвата,
доступности VPN, DNS и порта 53, автозапуска, режима резерва и черновика одним
сценарием: его результат показывают и шапка главного меню, и пункт «Сводка».
`InspectStatusSummaryHandler(proxy, processes, *, drafts=None)` получает
обработчик конфигурации Xray и XKeen, порт наблюдения процесса и порт
хранилища черновика; `None` означает неподключённый источник. Каждый нужный источник читается один раз, отказ одного не прерывает
чтение остальных: зависящие от него области получают `not_checked` с кодом
отказа в причине и описанием отказа со следующим шагом, неподключённый источник —
причину `source_not_connected`. `StatusSummaryView` содержит
`active_network_check` (всегда `False`), семь областей `areas` с состоянием,
проверкой и отказом источника, факты порта 53 `port_53` и факты режима резерва
`fallback`; PID, теги, имена файлов и адреса в него не входят.

| Ситуация | Результат |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Источник Xray, XKeen, процесса или хранилище черновика отказали или вернули некорректные данные | успех; зависящие области `not_checked` с кодом отказа источника и `source_error` |
| Источник не подключён | успех; зависящие области `not_checked` / `source_not_connected` |

Области, состояния, причины, правило режима резерва и пример описаны в [сводке
состояния](status-summary.md). Чтение и сборка сводки — функции
`read_summary_sources(proxy, processes, drafts=None)` и `build_status_summary(readings)`;
обработчик вызывает их по очереди, а быстрая проверка строит по тем же
ответам источников свои проверки.

## Быстрая проверка без изменений

`QuickCheck` проверяет согласованность прочитанных источников между собой
и явно перечисляет непроверенное; его результат показывает пункт 1 → 7 меню.
`QuickCheckHandler(proxy, processes, geodata)` получает обработчик конфигурации
Xray и XKeen, порт наблюдения процесса и порт инвентаря геобаз; `None` означает
неподключённый источник. Источники читаются один раз функциями сводки и чтения
установки, проверки областей сводки берутся из `build_status_summary`, сверх них
добавляются согласованность ссылок и тегов конфигурации Xray, разрешимость
ссылок на геобазы по инвентарю и согласованность выбранного режима порта 53
со списками портов и флагами init. `QuickCheckView` содержит
`active_network_check` (всегда `False`), итог `outcome` (`failed` либо
`incomplete`, значения «всё успешно» нет), счётчики `counts`, итог чтения
каждого источника `sources` с описанием отказа один раз и девять проверок
`checks`; PID, теги, имена файлов, адреса и записи списков в него не входят.

| Ситуация | Результат |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Источник отказал или вернул некорректные данные | успех; его итог чтения `failed` с `ErrorDetail`, зависящие проверки `not_checked` с кодом отказа |
| Источник не подключён | успех; его итог чтения `not_connected`, зависящие проверки `not_checked` / `source_not_connected` |
| Хотя бы одна проверка нашла расхождение | успех; `outcome` = `failed` |

Проверки, правило порта 53, представление и пример описаны в [быстрой
проверке](quick-check.md).

## Импорт правил маршрутизации

`ImportRoutingScheme` переводит действующий раздел `routing` частей Xray
в группы условий и политику маршрутизации в памяти. Обработчик
`ImportRoutingSchemeHandler(proxy)` принимает `InspectProxyConfigHandler`
и читает источники его методом `read()` с теми же порядком и кодами
отказов. Правило со списком доменов или адресов становится группой условий
с одним действием в порядке файла; непереводимое значение сохраняется
как неизвестная ссылка, правило с полями вне модели — как одно
неподдержанное условие, и такие объекты остаются только для просмотра
с машинной причиной. Действие определяется только по явному outbound или
балансировщику; финальное правило берётся из конфигурации только
в поддержанной форме. Действие балансировщика учитывает fallback: при
другом или неопределённом действии резерва группа доступна только для
просмотра с причиной, а упрощённая политика отсутствует. Варианты регистра
вложенных полей `strategy.type` и `strategy.settings` также дают режим
только для просмотра с причиной `field_case_variant`; тип стратегии не угадывается.
`RoutingSchemeView` содержит действующую часть,
группы с причинами, счётчики и сводку политики; домены, адреса, коды
наборов, теги правил и имена неизвестных полей в него не входят, а теги
outbound и балансировщиков показываются только в формате технического
идентификатора. Ничего не записывается и не сохраняется.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Отказ или некорректный ответ источника Xray или XKeen | коды сценария `inspect_proxy_config` без изменения |
| Прочитанные части не удалось перевести | `invalid_source_data` / `routing_import_failed`; доменная причина в `reason` |

Правила перевода, причины режима только для просмотра и пример
с искусственными источниками описаны в [импорте правил маршрутизации](routing-import.md).

## Метаданные менеджера и первичный импорт размещения

Оба сценария работают с портом `ManagerMetadataStore` — собственными
[метаданными менеджера](manager-metadata.md), например через файловое
хранилище `ManagerMetadataFiles`. `InspectManagerMetadataHandler(store)` только
читает их; `ImportStoragePlacementHandler(source, store)` дополнительно получает
порт `StoragePlacementSource.current_storage_placement() -> StoragePlacement` —
обнаруженное размещение собственных данных, истории и копий и лимиты истории.
Реальный источник — [StoragePlacementFiles](storage-placement-source.md), без изменения контракта импорта.
Источник только читает, не выбирает значения по умолчанию и сообщает об
отказе исключением.

Импорт вызывает источник один раз, затем один раз читает хранилище
и сравнивает; записей не больше одной. Размещение и лимиты сохраняются как
есть: неизвестное не заменяется отсутствующим, лимиты не меняются. Повторный
импорт без изменений ничего не записывает, а смену уже записанного размещения
не выполняет. Подробности поведения, сравнения и представлений — в разделе
[прикладных сценариев метаданных](manager-metadata.md#прикладные-сценарии).

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Источник размещения вызвал исключение | `source_failed` / `storage_placement_unavailable` |
| Источник вернул не `StoragePlacement`, повреждённую модель или модель с неизвестными полями | `invalid_source_data` / `invalid_storage_placement`; доменная причина в `reason` |
| Отказ хранилища | код `MetadataStoreFailure` без изменения: `source_failed` / `metadata_store_unavailable`, `metadata_store_unsafe`, `metadata_store_busy`, `metadata_revision_conflict` (при записи — с [записью конфликта](#конфликт-ревизий) `metadata`), `metadata_write_failed`, `metadata_write_unconfirmed`; `invalid_source_data` / `invalid_stored_metadata` |
| Непредвиденное исключение хранилища | `source_failed` / `metadata_store_failed` |
| Хранилище вернуло ответ не по контракту | `invalid_source_data` / `invalid_metadata_store_result` |
| Размещение не удалось объединить с прочитанными метаданными | `invalid_source_data` / `manager_metadata_inconsistent`; доменная причина в `reason` |
| Обнаруженное размещение отличается от записанного | `unsupported` / `storage_placement_mismatch` |

`reason` отказа хранилища передаётся, только если входит в известный набор
причин `StoreReason` или кодов домена для `invalid_stored_metadata`.
Отсутствие метаданных при просмотре — успешный результат с `present=False`.

## Сессия черновика

Четыре сценария модуля `keenvpn.application.draft_session` работают с портом
`DraftSessionStore` — одной [сессией черновика](draft-session.md), например
через файловое хранилище `DraftSessionFiles`. Создание и проверка
актуальности, кроме того, читают [отпечатки](draft-session.md#исходные-отпечатки)
управляемых источников через порт `SourceFingerprintSource`. Конфигурация Xray
и XKeen, настройки Keenetic и службы не меняются и не разбираются: черновик
ничего не применяет. Просмотр, создание и отмена один раз читают хранилище
и выполняют не больше одной записи или удаления; проверка актуальности читает
хранилище дважды и ничего не записывает.

- `InspectDraftHandler(store)` только читает: файл и каталог не создаются.
  Результат `DraftStatusView` — `present` и `draft` (`DraftView`: `draft_id`,
  `revision` — токен ревизии, `created_at` в виде `YYYY-MM-DDTHH:MM:SSZ`,
  `unknown_field_count` и `baseline` — источники с состояниями `present` или
  `absent` и число неизвестных записей либо `None`, если раздела в файле нет).
- `CreateDraftHandler(store, fingerprints, *, draft_ids=new_draft_id,
  clock=utc_now)` при существующем черновике отказывает, не читая источников.
  Иначе функцией `capture_baseline` из `keenvpn.application.source_baseline`
  по одному разу читает отпечаток каждого источника перечня `BaselineSource`
  по порядку и проверяет ответ (`read_fingerprint`). Первый отказ
  останавливает чтение, и черновик не создаётся. Затем сценарий создаёт
  сессию с новым UUID, текущим временем UTC с точностью до секунды и
  разделом `baseline` и возвращает её `DraftView` с токеном ревизии
  записанных байтов. Черновик, появившийся после чтения, хранилище отклоняет
  конфликтом ревизии.
- `DiscardDraftHandler(store)` получает `DiscardDraft(draft_id=...,
  expected_revision=...)` — идентификатор и токен ревизии из представления
  черновика; оба поля обязательны, их формат проверяется до чтения хранилища.
  Если черновика нет, хранилище закрепляет его отсутствие на диске, и
  результат — `DraftDiscardView(outcome="already_absent")`; отказ
  подтверждения, например повторный `draft_write_unconfirmed`, не считается
  успехом. Другой идентификатор — отказ `draft_mismatch`, другой токен —
  `draft_revision_conflict`; черновик в обоих случаях не удаляется.
  Совпадающий удаляется по прочитанной ревизии — `outcome="discarded"`.
  Удаляется только файл сессии, собственный каталог остаётся.
- `CheckDraftBaselineHandler(store, fingerprints)` получает
  `CheckDraftBaseline(draft_id=..., expected_revision=...)` с теми же
  обязательными полями, что и отмена, и выполняет общий помощник
  `check_draft_current(store, fingerprints, draft_id, expected_revision)`.
  Помощник проверяет формат полей до чтения хранилища, читает черновик и
  сверяет его с командой (`check_expected_draft`): черновика нет —
  `draft_revision_conflict` с записью «ожидалось `present`, найдено `absent`»,
  другой идентификатор — `draft_mismatch`, другой токен —
  `draft_revision_conflict`; источники в этих случаях не читаются. Затем
  функция `compare_baseline` из `keenvpn.application.source_baseline` по
  одному разу и по порядку читает отпечаток каждого источника перечня,
  в том числе не зафиксированного в черновике, и сравнивает с исходным
  (`same_fingerprint`): отказ одного источника не останавливает чтение
  остальных. После источников помощник читает черновик повторно: изменившийся
  за время проверки — `draft_revision_conflict`, исчезнувший — тот же код
  с записью `present`/`absent`; это важнее расхождений источников. Успех —
  `DraftBaselineCheckView(outcome="current", draft_id)`; помощник при
  успехе возвращает прочитанный `StoredDraftSession`, ревизию для записи
  вызывающий берёт из него, а не из команды.

Токен ревизии (`draft_revision_token`) — 32 шестнадцатеричные цифры
в нижнем регистре: первые 128 бит SHA-256 от метки домена и ревизии файла.
Он меняется вместе с любым байтом файла, но не совпадает ни с ревизией, ни
с хешами источников и не позволяет их получить; сырую ревизию из 64 цифр
команда отклоняет как `invalid_command`. Токен не секрет, но интерфейс
передаёт его только обратно в команды: в ошибки, записи конфликта и вывод меню
он не входит. Общие помощники команд, меняющих черновик, —
`valid_revision_token`, `valid_expected_draft(draft_id, expected_revision)`
и `check_expected_draft(stored, draft_id, expected_revision)`.

Черновик устарел, если хотя бы один источник разошёлся с исходным
отпечатком: изменился, исчез или появился. `absent` совпадает только
с `absent`; у каталога частей Xray новая, удалённая или переименованная
часть — расхождение. Черновик, который эта версия сверить не может, тоже
считается устаревшим: в разделе нет записи источника, раздела нет вовсе
(все источники — `unknown`/найденное) или в нём есть записи источников,
неизвестных этой версии. Источник, который прочитать не удалось, совпадением
не считается. Если других расхождений нет, отказ несёт код первого отказа
чтения с причиной, и проверку можно повторить после восстановления
источника; при любом расхождении — `draft_baseline_changed` с шагом
`recreate_draft`. Записи конфликта — по одной на источник, в порядке
перечня, без хешей и имён частей.

Самостоятельная проверка `CheckDraftBaseline` читает снимок состояния без
блокировки черновика и источников. Внутренняя
[координация применения](draft-session.md#координация-применения) вызывает
ту же проверку под блокировкой черновика и удерживает её до завершения
переданного исполнителя. Внешние изменения источников после сверки
требуют отдельной проверки при записи.

Путь, ревизия файла, хеши, имена частей Xray, имена и значения неизвестных
полей в результаты не попадают.

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды, идентификатор не UUID в нижнем регистре, токен ревизии не из 32 шестнадцатеричных цифр в нижнем регистре, версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Создание при существующем черновике | `unsupported` / `draft_exists` с [записью конфликта](#конфликт-ревизий); черновик не перезаписывается |
| Источник отпечатка недоступен при создании | `source_failed` / `draft_baseline_unavailable` с [кодом отказа чтения](#отказ-чтения-роутера) в `reason`; непредвиденное исключение источника — тот же код без `reason`; остальные источники не читаются, черновик не создаётся |
| Источник вернул некорректный отпечаток, отпечаток другого источника или ответ не по контракту | `invalid_source_data` / `invalid_draft_baseline_source`; ошибка модели, поднятая внутри источника, — с её кодом в `reason`, например `invalid_baseline_parts` |
| Отмена или проверка черновика с другим идентификатором | `unsupported` / `draft_mismatch` с записью конфликта; черновик не удаляется |
| Отмена или проверка с устаревшим токеном ревизии: черновик изменился после чтения интерфейсом | `source_failed` / `draft_revision_conflict` с записью конфликта; черновик не удаляется |
| Проверка: черновика нет, или он изменился либо исчез за время проверки | `source_failed` / `draft_revision_conflict` с записью конфликта черновика |
| Проверка: источник разошёлся с исходным отпечатком, не зафиксирован в черновике, раздела нет или в нём есть неизвестные записи | `source_failed` / `draft_baseline_changed` с [записями конфликта](#конфликт-ревизий) источников, шаг `recreate_draft` |
| Проверка: источник не прочитан, других расхождений нет | код первого отказа: `source_failed` / `draft_baseline_unavailable` с кодом отказа чтения в `reason` или `invalid_source_data` / `invalid_draft_baseline_source`, с записями конфликта непрочитанных источников |
| Отказ хранилища | код `DraftStoreFailure` без изменения: `source_failed` / `draft_store_unavailable`, `draft_store_unsafe`, `draft_store_busy`, `draft_revision_conflict` (при создании и удалении — с записью конфликта), `draft_write_failed`, `draft_write_unconfirmed`; `invalid_source_data` / `invalid_stored_draft` |
| Непредвиденное исключение хранилища | `source_failed` / `draft_store_failed` |
| Хранилище вернуло ответ не по контракту | `invalid_source_data` / `invalid_draft_store_result` |

`reason` отказа хранилища передаётся, только если входит в известный набор
причин `StoreReason` или кодов домена для `invalid_stored_draft`. Повреждённый
файл и файл другой версии схемы ни один сценарий не перезаписывает и не удаляет.

### Решение о выходе из меню

`InspectMenuExitHandler(store)` из `keenvpn.application.menu_exit` получает
порт `DraftSessionStore` либо `None`, если хранилище не подключено, и
выполняет `InspectMenuExit()`. Хранилище читается не больше одного раза общей
функцией `read_stored_draft` и не меняется; актуальность черновика не
проверяется. `MenuExitView` содержит `decision` (`MenuExitDecision`),
`reason` (`MenuExitReason`), `draft_created_at` и `store_error`; решение
однозначно задаётся причиной, а модель проверяет точные типы и согласованность
полей.

| Ситуация | `decision` / `reason` |
| --- | --- |
| Неверный тип команды или версия | отказ `invalid_request` / `invalid_command`, `unsupported_contract_version`; хранилище не читается |
| Хранилище не подключено | `exit` / `draft_store_not_connected`; хранилище не вызывается |
| Чтение подтвердило, что черновика нет | `exit` / `no_draft` |
| Есть черновик | `confirm` / `draft_present` с `draft_created_at` в виде `YYYY-MM-DDTHH:MM:SSZ`; идентификатора и токена ревизии нет |
| Отказ хранилища, повреждённый файл, непредвиденное исключение или ответ не по контракту | `confirm` / `draft_not_checked` со `store_error` — тем же кодом, что у [сценариев черновика](#сессия-черновика), и следующим шагом |

Отказ хранилища не делает сценарий неуспешным и не превращается в выход,
будто черновика нет. `KeyboardInterrupt` и `SystemExit` проходят наружу.

## Правила с названиями и идентификаторами

`InspectRoutingRules` и `AssignRuleIdentifiers` работают поверх обработчика
`ImportRoutingSchemeHandler` (его метод `read()`, тот же порядок чтения и коды
отказов источников Xray и XKeen) и порта `ManagerMetadataStore`. Просмотр
один раз читает схему и метаданные, привязывает записи раздела `rules`
к правилам по семантическому ключу и ничего не записывает: отсутствие
метаданных или раздела — состояние, а не отказ. Присвоение после того же
чтения генерирует идентификаторы фабрикой `rule_ids` (по умолчанию `uuid4`
в канонической строчной форме) только для правил с причиной `record_missing`,
дописывает записи без названия и пишет раздел один раз, только если
канонические байты кандидата отличаются от прочитанного файла; без правил,
которым нужен идентификатор, файл не создаётся. Правила, для которых ключ
неоднозначен, идентификаторов не получают; записи без правила сохраняются.
Подробности, представления и пример — в [импорте правил](routing-import.md#названия-и-идентификаторы-правил).

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Отказ или некорректный ответ источника Xray или XKeen | коды сценария `inspect_proxy_config` без изменения; хранилище не читается |
| Прочитанные части не удалось перевести | `invalid_source_data` / `routing_import_failed`; доменная причина в `reason` |
| Отказ хранилища, непредвиденное исключение или ответ не по контракту | те же коды, что у [сценариев метаданных](#метаданные-менеджера-и-первичный-импорт-размещения) |
| Записи не удалось привязать к правилам | `invalid_source_data` / `rule_binding_failed`; доменная причина в `reason` |
| Фабрика вернула идентификатор неверного формата, уже занятый или вызвала исключение | `invalid_source_data` / `rule_id_generation_failed`; запись не выполняется |
| Записи правил не удалось объединить с прочитанными метаданными | `invalid_source_data` / `manager_metadata_inconsistent`; доменная причина в `reason` |

## Список правил для меню

`ListRoutingRules` показывает группы правил в фактическом порядке
действующего раздела `routing` вместе с названиями и идентификаторами
из метаданных менеджера для пункта меню «Все правила по порядку / поиск».
`ListRoutingRulesHandler(routing, store)` принимает обработчик
`ImportRoutingSchemeHandler` и порт `ManagerMetadataStore` либо `None`:
источники Xray и XKeen читаются один раз обработчиком конфигурации прокси,
схема строится методом `import_models()` с тем же переводом и кодами, что
у импорта, позиции назначений берутся из структурной сводки тех же моделей.
Метаданные читаются одним чтением хранилища, если оно подключено. Их
отсутствие и отказ хранилища — состояния `metadata_state`, а не отказ
списка: при `absent` каждое правило показано без идентификатора с причиной
`record_missing`, при `failed` в `metadata_error` лежит отказ хранилища
с безопасным следующим шагом, а правила показаны без идентичности, при
`not_connected` идентичность не читалась. Название правила входит
в представление после проверки `valid_rule_name` как пользовательский текст,
идентификатор — после проверки формата. Ничего не записывается.
Подробности и представление — в [списке правил для меню](routing-import.md#список-правил-для-меню).

| Ситуация | Категория и код |
| --- | --- |
| Неверный тип команды или версия | `invalid_request` / `invalid_command`, `unsupported_contract_version` |
| Отказ или некорректный ответ источника Xray или XKeen | коды сценария `inspect_proxy_config` без изменения; хранилище не читается |
| Прочитанные части не удалось перевести | `invalid_source_data` / `routing_import_failed`; доменная причина в `reason` |
| Отказ хранилища, непредвиденное исключение или ответ не по контракту | успех со состоянием `failed`; тот же код, что у [сценариев метаданных](#метаданные-менеджера-и-первичный-импорт-размещения), в `metadata_error` |
| Записи не удалось привязать к правилам | `invalid_source_data` / `rule_binding_failed`; доменная причина в `reason` |

## Тестовые адаптеры в памяти

Модуль [`tests/support/in_memory.py`](../tests/support/in_memory.py) содержит
управляемые реализации семнадцати используемых портов. Это средства тестов:
application получает их через конструкторы обработчиков и не импортирует
`tests`. Адаптеры не используют файлы, сеть, SSH или процессы.

| Адаптер | Настройка и наблюдение |
| --- | --- |
| `InMemoryRoutingPolicySource` | `outcome` — ответ источника правил, `calls` — число обращений |
| `InMemoryConnectionLinkParser` | `outcome` — ответ парсера, `calls` — число обращений; ссылка не сохраняется в полях адаптера и в его кадре |
| `InMemoryConnectionProfileSource` | `set_response(profile_id, outcome)` — ответ по точному UUID; `calls` — tuple запрошенных ID; отсутствие профиля задаётся явно как `None` |
| `InMemoryKeeneticPolicySource` | `outcome` — ответ источника политик Keenetic, `calls` — число обращений; роутер и RCI не читаются |
| `InMemoryKeeneticHotspotSettingsSource` | `outcome` — ответ источника настроек hotspot, `calls` — число обращений |
| `InMemoryKeeneticRegistrationSource` | `outcome` — ответ реестра регистраций, `calls` — число обращений |
| `InMemoryKeeneticHotspotRuntimeSource` | `outcome` — ответ наблюдаемого состояния клиентов, `calls` — число обращений |
| `InMemoryXrayConfigSource` | `outcome` — ответ источника частей конфигурации Xray, `calls` — число обращений; файлы и Xray не читаются |
| `InMemoryXKeenSettingsSource` | `outcome` — ответ источника `xkeen.json`, `calls` — число обращений |
| `InMemoryXKeenInitSource` | `outcome` — ответ источника параметров init XKeen, `calls` — число обращений; init не исполняется |
| `InMemoryXKeenListSource` | `set_response(name, outcome)` — ответ списка по точному `XKeenListName`; `calls` — tuple запрошенных имён; другое имя при настройке — `AdapterSetupError` |
| `InMemoryGeoDatabaseSource` | `outcome` — ответ источника инвентаря геобаз, `calls` — число обращений; каталог и файлы не читаются |
| `InMemoryXrayProcessSource` | `outcome` — ответ источника наблюдения процесса Xray, `calls` — число обращений; `pidof`, файлы и команды XKeen не вызываются |
| `InMemoryGeoDataSource` | `set_response(condition, values, outcome)` — ответ точного запроса; `calls` — неизменяемый снимок истории `GeoDataCall` |
| `InMemoryStoragePlacementSource` | `outcome` — обнаруженное размещение, `calls` — число обращений; монтирования, UUID и файлы не читаются |
| `InMemoryManagerMetadataStore` | `content` — байты файла метаданных или `None`; `read_failure`, `write_failure`, `publish_before_failure` и `before_revision_check` — отказы и внешняя правка; `read_calls`, `write_calls` (tuple `MetadataWriteCall`) и `publications` — наблюдение |
| `InMemoryDraftSessionStore` | `content` — байты файла черновика или `None`; `read_failure`, `write_failure`, `publish_before_failure` и `before_revision_check` — отказы и внешняя правка; `read_calls`, `create_calls`, `remove_calls` и `changes` — наблюдение |
| `InMemorySourceFingerprints` | `set_response(source, outcome)` — отпечаток или отказ по точному `BaselineSource`; `calls` — tuple запрошенных источников; хеши не вычисляются, другой тип при настройке — `AdapterSetupError` |

Ответы повторяются до явной замены. `outcome` возвращается как есть, а экземпляр
`BaseException` вызывается как отказ, включая `KeyboardInterrupt`/`SystemExit`.
Для проверки защиты application можно намеренно вернуть неправильный тип,
например `None`.

Ошибка подготовки теста — `AdapterSetupError` — наследует `BaseException`.
Поэтому сценарий не превращает её в `source_failed`, и тест прерывается:

- незаданный ответ вызывает `UnconfiguredResponseError`;
- класс исключения вместо экземпляра, например `OSError` без скобок, вызывает
  `AdapterSetupError`.

Так тест настроенного отказа не может пройти без самого отказа. Незаданный ответ
не заменяется `NO_MATCH`, `UNKNOWN` или прямым маршрутом: эти состояния задаются
явно через `GeoMatch`.

Ключ геоответа включает тип условия, все метаданные базы, имя набора и полный
tuple значений с учётом порядка. `set_response` приводит значения к той же форме,
что и `RoutingContext`: домен — к нижнему регистру и IDNA без завершающей точки,
IP — к стандартной записи. Значения, которые не являются tuple строк,
отклоняются `TypeError`, некорректные домен или IP — `RoutingValidationError`.
Адаптер не читает геобазы и не вычисляет членство в наборе.

Настроенное исключение — один и тот же объект. Перед каждым вызовом адаптер
сбрасывает его traceback и `__context__`, поэтому кадры прошлых вызовов
не накапливаются. После отказа исключение удерживает кадры последнего вызова,
включая команду обработчика, до следующего вызова или замены ответа: присваивания
`outcome` или `set_response` для того же запроса. Замена сбрасывает traceback
и `__context__` прежнего исключения, даже если тест хранит его в переменной.
Не выводите его traceback с локальными переменными.

`InMemoryManagerMetadataStore` повторяет семантику ревизии файлового хранилища
штатными функциями формата: чтение отсутствующего файла даёт `None`, повреждённые
байты и другая версия схемы — `invalid_stored_metadata` с кодом домена; запись
кодирует модель (некорректная — `ManagerMetadataError`), сверяет текущую
ревизию с ожидаемой и при расхождении отказывает `metadata_revision_conflict`
без изменения байтов, совпадающие байты повторно не публикует и возвращает
SHA-256 байтов. `write_failure` срабатывает до сверки без изменения байтов,
а при `publish_before_failure=True` — после публикации, как неподтверждённая
запись. `before_revision_check` вызывается непосредственно перед сверкой
ревизии и позволяет имитировать внешнюю правку. Отказ задаётся экземпляром
исключения, байты — `bytes` или `None`; иное значение — `AdapterSetupError`.
`repr()` адаптера и `MetadataWriteCall` не показывает модели и байты.

`InMemoryDraftSessionStore` так же повторяет семантику `DraftSessionFiles`:
отсутствующий файл — `None`, повреждённые байты и другая версия схемы —
`invalid_stored_draft` с кодом домена. Создание кодирует модель (некорректная —
`DraftSessionError`) и требует отсутствия черновика, удаление проверяет формат
ревизии и сверяет её с текущей; расхождение или отсутствие —
`draft_revision_conflict` без изменения байтов. `write_failure`,
`publish_before_failure` и `before_revision_check` действуют для создания
и удаления так же, как у адаптера метаданных. `repr()` адаптера не показывает
модели, идентификаторы и байты.

`InMemoryConnectionProfileSource` следует тем же правилам отказов и очистки
кадров. Незаданный UUID вызывает `UnconfiguredResponseError`, а ответ `None`
означает отсутствие профиля. Неверный тип или нулевой UUID при настройке
вызывает `AdapterSetupError`. `repr()` адаптера скрывает ответы.

Пример тестового модуля `tests/test_<имя>.py`, запускаемого через
`unittest discover -s tests`:

```python
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.application.routing import ExplainRoute, ExplainRouteHandler
from keenvpn.domain.routing import GeoDatabase, GeoDatabaseKind, GeoIPCondition, RoutingAction, RoutingRule
from keenvpn.domain.routing_explanation import GeoMatch, IPSource
from keenvpn.domain.routing_policy import FinalRoutingRule, MatchResult, RoutingPolicy
from tests.support.in_memory import InMemoryGeoDataSource, InMemoryRoutingPolicySource

database = GeoDatabase(GeoDatabaseKind.GEOIP, "fixture-ip", version="test-v1")
condition = GeoIPCondition(database, "test-set")
policies = InMemoryRoutingPolicySource(RoutingPolicy(
    (RoutingRule(condition, RoutingAction.VPN),), FinalRoutingRule(RoutingAction.DIRECT),
))
geodata = InMemoryGeoDataSource()
addresses = ("192.0.2.10",)
geodata.set_response(condition, addresses, GeoMatch(MatchResult.MATCH, database))
handler = ExplainRouteHandler(policies, geodata)
command = ExplainRoute(ips=addresses, ip_source=IPSource.DESTINATION)
assert handler.execute(command).data.selection.action == "VPN"
assert geodata.calls[0].values == addresses

geodata.set_response(condition, addresses, OSError("Искусственный отказ источника."))
result = handler.execute(command)
assert result.error.code == "rule_matcher_failed"
assert result.data is None
assert policies.calls == 2
```

Пакет импортируется как `tests.support`, поэтому модуль также запускается
напрямую: `python3 -I -S -B tests/test_<имя>.py`.

`tests/support/snapshot.py` собирает модели политик, настроек hotspot, регистраций
и наблюдений из [обезличенного снимка](../tests/fixtures/router_snapshot/README.md)
функциями адаптера `keenvpn.adapters.keenetic_rci`, а `snapshot_keenetic_sources()`
возвращает четыре заполненных источника в памяти с общим снимком счётчиков `calls`.
Так же `snapshot_proxy_sources()` собирает части Xray, настройки, извлечённые флаги
init и списки снимка функциями адаптеров `keenvpn.adapters.xray_configs` и
`keenvpn.adapters.xkeen_files` в четыре источника конфигурации прокси; размер
и SHA-256 настроек XKeen относятся к сериализации проекции, а не к файлу роутера.
`snapshot_installation_sources()` объединяет оба набора с искусственными
`synthetic_geo_inventory()` (найденный `geoip.dat` с известным источником
и неизвестной версией, отсутствующий `geosite.dat`) и `synthetic_xray_process()`
(один процесс и маркер готовности): в снимке нет файлов геобаз и состояния процессов.
`synthetic_storage_placement(root)` даёт искусственное обнаруженное размещение
для `InMemoryStoragePlacementSource`: простой вариант, три проверенных каталога
одного раздела под `root` и известные размер и срок истории. Размещения в снимке
нет, и эти значения не являются значениями по умолчанию.

`GeoDataCall.condition` и `.values` доступны тесту явно. `repr()` истории
показывает только тип условия и число значений, а `repr()` адаптеров скрывает
ответы. Используйте только искусственные данные, в том числе в исключениях.
Прямой доступ к полям или дамп объектов не является безопасным отчётом.
`InMemoryConnectionLinkParser` не проверяет переданную ссылку: тесты синтаксиса
URI должны использовать `TrojanLinkParser`. Успех с настроенными ответами
проверяет сценарий, а не работоспособность VPN.

Общие проверки для тестов сценариев:

- `tests.support.isolation.forbid_external_effects()` на время блока запрещает
  терминал, файлы, сеть и запуск процессов. При выходе, в том числе по исключению
  блока, он сообщает о запрещённом вызове, даже если сценарий перехватил его отказ.
  Проверяются также чтение строк и итерация по stdin, скрытый ввод `getpass`,
  определение размеров терминала, `isatty()` стандартных потоков и `os.isatty`,
  `os.read`/`os.write` и исходные стандартные
  потоки `sys.__stdin__`, `sys.__stdout__`, `sys.__stderr__`. Подмены восстанавливаются
  после выхода из блока. Кодеки IDNA и Punycode загружаются при импорте помощника,
  до запрета `exec`, поэтому нормализация доменов внутри блока не зависит от порядка
  тестов. Это контроль перечисленных API, а не системная песочница.
- `tests.support.privacy.reachable()` возвращает объекты, достижимые из результата.
- `tests.support.privacy.frame_locals()` возвращает локальные переменные кадров
  указанного модуля из traceback; отсутствие таких кадров считается ошибкой теста.

## Локальная проверка

```sh
python3 -I -S -B -m unittest discover -s tests -p 'test_application*.py' -v
python3 -I -S -B -m unittest discover -s tests -p test_profile_preparation.py -v
python3 -I -S -B -m unittest discover -s tests -p test_in_memory_adapters.py -v
```

Тесты используют искусственные ссылки, домены и документальные IP-адреса,
управляемые источники с отказами и проверяют отсутствие обращений к терминалу
и приватных значений в результатах. Роутер и сеть не требуются.

`test_application_boundary.py` проверяет направления импортов application,
domain и adapters, включая относительные импорты и алиасы, и запрещает
зависимости от интерфейса, терминальных библиотек, тестовых адаптеров и явную
динамическую загрузку: `__import__`, `exec`, `eval`, `compile`, `importlib`,
`pkgutil` и `runpy`. Проверка исходников выявляет `input`/`print` и
ANSI-последовательности в строках и байтах, а в application и domain — также
прямой ввод-вывод через `open`, `os.read`, `os.write` и `os.open`; адаптерам
чтение файлов разрешено. Она дополнена выполнением проверки ссылки и объяснения
маршрута с запрещённым терминалом и представлением результата вызывающим кодом в JSON и текст из
безопасных данных без повторных обращений к парсеру и источникам. Обычные
сообщения и безопасные словари разрешены. Это проверка явных зависимостей и выполненных ветвей,
а не доказательство отсутствия любых возможных динамических обращений.

`test_application_next_steps.py` проверяет каталог следующих шагов: текст каждого
кода, отсутствие предложений прямого маршрута и отключения защиты, шаг каждой
категории и переопределений, снимок кодов, которые сценарии задают литералами
(собирается из исходников application, а не вручную), присутствие шага в
результатах настоящих сценариев, включая каждый отказ хранилища метаданных,
отсутствие приватных значений в `to_dict()` и `repr`, а также снимок контракта
версии 1: ключи результата, ошибки и записи конфликта, категории, коды шагов
и значения перечислений конфликта.

`test_application_draft_baseline_check.py` проверяет блокировку устаревшего
черновика: каждый переход источника и совпадение `absent`/`absent`, любое
изменение набора частей Xray, источник без записи в черновике, черновик без
раздела и неизвестные записи раздела, отказ чтения и некорректный отпечаток
посреди перечня с чтением остальных источников, выбор кода по первому отказу
и при расхождении, формат команды до чтения, отсутствующий и другой черновик,
устаревший токен, изменение и исчезновение черновика во время проверки,
отказы хранилища, отсутствие любых записей хранилища, тестовый двойник
применения, который не пишет поверх нового состояния, показ в CLI и
отсутствие хешей, имён частей, токенов, ревизий и путей с фиксированным
`operation_id`.

`test_application_menu_exit.py` проверяет решение о выходе: отсутствие
и наличие черновика, каждый отказ хранилища со своим шагом, непредвиденное
исключение и повреждённый файл без их текста, ответы не по контракту,
неподключённое хранилище, прерывания, неверную команду и версию без чтения,
настоящее файловое хранилище во временном каталоге без изменения файла,
инварианты `MenuExitView`, стабильные коды, отсутствие изменений хранилища,
идентификатора, токена и значений неизвестных полей в результате
с фиксированным `operation_id`.

`test_application_conflicts.py` проверяет записи конфликта: допустимые
сочетания ожидаемого и найденного состояния, в том числе для каждого
источника и неизвестного источника, отказ совпадений, «другой ревизии» без
ожидаемого объекта и источника у черновика и метаданных, точные типы вместо
строки или другого перечисления с теми же значениями, запрет повторов объекта,
порядок и JSON-обход `to_dict()`, неизменность равенства прежних ошибок,
отсутствие значений, ревизий и путей и подписи только для чтения.

`test_application_checks.py` проверяет словарь статусов проверок: четыре значения
и их подписи, отличие от `OperationStatus` и отказ строки или другого перечисления
вместо `CheckStatus`, инварианты проверки и набора, запрет итога сетевой проверки
в пассивном результате, формат `to_dict()`, построители проверок по процессу
Xray, геобазам, конфигурации Xray и режиму порта 53 без значений источников
и общие помощники невыполненной проверки и первого отказа источника.

`test_application_status_summary.py` проверяет сводку состояния: семь областей
снимка, однократное чтение источников в фиксированном порядке, отказ каждого
источника только в его областях без прерывания остальных чтений, неподключённые
источники без вызовов, каждое состояние и статус каждой области, правило режима
резерва, точные типы и инварианты моделей, совпадение результата разделённых
чтения и сборки с результатом обработчика и отсутствие приватных значений.

`test_application_quick_check.py` проверяет быструю проверку: девять проверок
снимка и совпадение проверок областей со сводкой, порядок и однократность чтения
семи источников, отказ и некорректный ответ каждого источника только в его
проверках с описанием отказа один раз, неподключённые источники без вызовов,
каждый статус каждой проверки, включая матрицы согласованности конфигурации Xray
и режима порта 53, согласованность итога со счётчиками, точные типы и инварианты
моделей и отсутствие приватных значений.

`test_application_profiles.py` отдельно проверяет просмотр профиля без внешних
эффектов, ошибки источника, соответствие ID, версии и протокола, приватность
результата и его представление без повторных запросов к источнику.

`test_profile_preparation.py` проверяет сборку профиля из готовых параметров
и URI через реестр, сценарий `InspectProfileLink`, сохранность полей,
неподдерживаемые версии и протоколы, безопасные отказы и отсутствие внешних эффектов.
