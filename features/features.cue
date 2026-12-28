// Status: unverified · Last verified: 2026-12-22 · [AI - claude-sonnet-5-6]
// Feature behavior was read from the application and its tests. Owner review and live verification are pending.
package features

// Every test of both test modules must be listed by exactly one automated check: `target` names a suite,
// `match` (a regexp over test names) takes a part of it, the check without `match` takes the rest.

import "list"

#Feature: {
	id:          =~"^[a-z][a-z0-9-]*$"
	name:        string & !=""
	description: string & !=""
	entryPoints: [string, ...string]
	checks:      [#Check, ...#Check]
}

#Check: {
	expect: string & !=""
	kind:   "automated" | "manual"
	if kind == "automated" {
		target: =~"^(Gate425Tests|Gate425UITests)/[A-Za-z][A-Za-z0-9]*(\\.[A-Za-z][A-Za-z0-9]*)*$"
		match?: string & !=""
	}
}

features: [...#Feature] & [
	{
		id:          "github"
		name:        "GitHub Apps"
		description: "Выпускает токен установки GitHub App с указанными репозиториями и правами. По умолчанию использует кеш, только если до истечения токена больше 45 минут. В MCP github_token параметр min_remaining_minutes задаёт свой минимум от 1 до 59 минут включительно. Поле cached показывает, выдан ли токен из кеша. Срок гранта задаётся отдельно в секундах через ttl_seconds или --ttl-seconds. Для повышенных прав, например записи в workflows, требуется отдельное одобрение. Команды CLI github-token и git-credential (git credential helper) есть только в сборке с флагом GATE425_CLI_COMMANDS."
		entryPoints: ["github_token", "repositories", "gate425 github-token", "gate425 git-credential"]
		checks: [
			{kind: "automated", target: "Gate425Tests/GitHubProviderTests", expect: "Установка ищется у пользователя, затем у организации; выпуск токена передаёт заданные репозитории и права; токен переиспользуется из кеша, отзывается при завершении гранта и не попадает в описания объектов."},
			{kind: "automated", target: "Gate425Tests/GitHubAppsTests", expect: "Несколько App хранятся раздельно; повторный импорт того же App ID меняет ключ; неоднозначные имена отклоняются; старая одиночная настройка мигрирует один раз."},
			{kind: "automated", target: "Gate425Tests/GitHubAppCheckTests", expect: "Проверка App выпускает тестовый токен и отзывает его; чужой App ID, отсутствие установок и ошибка выпуска дают неуспешный отчёт."},
			{kind: "automated", target: "Gate425Tests/GitHubAppCheckStoreTests", expect: "Отчёт проверки сохраняется и отбрасывается при смене ключа или App ID; токенов в нём нет."},
			{kind: "automated", target: "Gate425Tests/GitHubAppImportModelTests", expect: "Выбор файла ключа ничего не импортирует; импорт идёт один раз по подтверждению, при ошибке форма сохраняется."},
			{kind: "automated", target: "Gate425Tests/PasswordApprovalTests", expect: "На Mac без биометрии App и все прочие источники (Infisical, Kubernetes, AWS/R2, KV) добавляются и одобряются паролем только при включённой настройке Allow password approval; выключенная настройка отклоняет их; одобрение паролем никогда не открывает секрет под Touch ID."},
			{kind: "automated", target: "Gate425Tests/GitHubAppAvatarTests", expect: "Аватар App запрашивается только по числовому App ID и сохраняется локально."},
			{kind: "automated", target: "Gate425Tests/BrokerTests", match: "^(github|hasLiveGitHub|endGitHub|pendingGitHub|repositories|namedApp|unknownApp|appNotInstalled|appById|appIDAndAlias|ambiguousApp|reposList|ownerWideRequest|statusListsAutomatic)", expect: "Брокер выбирает нужный App без подмены другим; repositories отвечает только по живому гранту и без токена."},
			{kind: "automated", target: "Gate425Tests/CLIProtocolTests", match: "^(credential|githubToken)", expect: "Команды github-token и git credential разбирают аргументы и атрибуты; неподдерживаемые запросы отклоняются."},
		]
	},
	{
		id:          "infisical"
		name:        "Infisical"
		description: "Получает токен импортированной machine identity и выдаёт секреты проекта через CLI."
		entryPoints: ["infisical_token", "gate425 infisical-token", "gate425 infisical-secrets"]
		checks: [
			{kind: "automated", target: "Gate425Tests/InfisicalClientTests", expect: "Вход и отзыв идут на заданный хост, перенаправления отклоняются, токен переиспользуется и отзывается при завершении гранта."},
			{kind: "automated", target: "Gate425Tests/InfisicalHostTests", expect: "Принимаются только допустимые адреса хоста, из них строятся адреса входа и отзыва."},
			{kind: "automated", target: "Gate425Tests/InfisicalStoreTests", expect: "Запись identity читается обратно, секрет не попадает в описания, логин идёт на хост из защищённой записи."},
			{kind: "automated", target: "Gate425Tests/InfisicalIdentityImporterTests", expect: "Неверный ввод отклоняется до Touch ID; отмена ничего не сохраняет; замена завершает гранты."},
			{kind: "automated", target: "Gate425Tests/InfisicalSecretsArgumentsTests", expect: "Запрос секретов разбирается строго; отсутствующие значения дают ошибку без значений; export для shell квотируется."},
			{kind: "automated", target: "Gate425Tests/InfisicalSecretsBrokerTests", expect: "Секреты выдаются все или ни одного; ограниченная identity проверяет каждое расположение и не отдаёт токен наружу."},
			{kind: "automated", target: "Gate425Tests/InfisicalSettingsRenderTests", expect: "Изображения листа Add Source для Infisical в обеих темах содержат видимые элементы; контраст текста отключённой кнопки не ниже 3:1."},
			{kind: "automated", target: "Gate425Tests/BrokerTests", match: "^(infisical|tamperedInfisical|catalogListsInfisical|statusListsInfisical)", expect: "Грант отдельный на каждую identity и не смешан с GitHub; удалённая или подменённая запись не выдаёт токен."},
		]
	},
	{
		id:          "kubernetes"
		name:        "Kubernetes"
		description: "Из импортированного kubeconfig выпускает короткоживущий токен для указанного ServiceAccount и namespace. Поддерживает выдачу kubeconfig файлом."
		entryPoints: ["kubernetes_token"]
		checks: [
			{kind: "automated", target: "Gate425Tests/KubernetesClientTests", expect: "TokenRequest идёт в заданные namespace и ServiceAccount; срок не меньше 600 с и не выходит за грант; после конца гранта токен не выдаётся; доверяется только CA из kubeconfig."},
			{kind: "automated", target: "Gate425Tests/KubernetesKubeconfigTests", expect: "Принимаются сертификат клиента или bearer-токен; exec, auth-provider, отключённая проверка TLS и нестандартный YAML отклоняются."},
			{kind: "automated", target: "Gate425Tests/KubernetesClusterImporterTests", expect: "Небезопасный kubeconfig отклоняется до записи; доступ проверяется до Touch ID; замена и удаление завершают гранты."},
			{kind: "automated", target: "Gate425Tests/KubernetesRootImportTests", expect: "По root-доступу создаются namespace, ServiceAccount и привязка роли view."},
			{kind: "automated", target: "Gate425Tests/KubernetesImportProbeStateTests", expect: "Запоздавший результат проверки не меняет состояние импорта для нового выбора."},
			{kind: "automated", target: "Gate425Tests/KubernetesIdentityTests", expect: "Ключи RSA и EC из PEM читаются; доверие привязано к импортированному CA."},
			{kind: "automated", target: "Gate425Tests/KubernetesHostTests", expect: "Адрес кластера принимается только по HTTPS, без логина и query."},
			{kind: "automated", target: "Gate425Tests/KubernetesStoreTests", expect: "Запись кластера читается обратно, ключи и токены не попадают в описания."},
			{kind: "automated", target: "Gate425Tests/KubernetesSettingsRenderTests", expect: "Лист Add Source для Kubernetes рисуется в состояниях обнаружения и проверки ServiceAccount; черновик kubeconfig не показывает исходный текст."},
			{kind: "automated", target: "Gate425Tests/BrokerTests", match: "^(kubernetes|tamperedKubernetes|catalogListsKubernetes|statusListsKubernetes|brokerRejectsExpiredKubernetes)", expect: "Грант отдельный на каждый кластер; изменённая запись или конец гранта во время выпуска отменяют выдачу."},
			{kind: "manual", expect: "На согласованном кластере выданный kubeconfig открывает ресурсы в пределах RBAC этого ServiceAccount."},
		]
	},
	{
		id:          "aws-r2"
		name:        "AWS и Cloudflare R2"
		description: "После одобрения возвращает данные выбранного импортированного профиля. CLI поддерживает credential_process и переменные AWS для shell."
		entryPoints: ["aws_credential", "gate425 aws-credential", "gate425 aws-env"]
		checks: [
			{kind: "automated", target: "Gate425Tests/R2BrokerTests", expect: "Грант действует для выбранного профиля на срок из настроек; изменённая запись не выдаёт ключи."},
			{kind: "automated", target: "Gate425Tests/R2StoreTests", expect: "Профиль читается обратно, ключи не попадают в описания, срок ограничен потолком политики."},
			{kind: "automated", target: "Gate425Tests/R2CredentialProcessTests", expect: "credential_process получает только нужные поля; значение кешируется до конца гранта."},
			{kind: "automated", target: "Gate425Tests/AwsUIDTests", expect: "Профиль находится по точному UID или имени; имя не может совпадать с чужим UID."},
			{kind: "automated", target: "Gate425Tests/AwsCredentialBlobTests", expect: "Старые записи без session token читаются; токен появляется в ответе, только когда задан."},
			{kind: "automated", target: "Gate425Tests/AwsArgumentsTests", expect: "Задаётся ровно один из --profile или --uid; export для shell квотируется и сбрасывает чужой session token."},
			{kind: "automated", target: "Gate425Tests/AwsImporterTests", expect: "Импорт и правка под Touch ID; смена ключей завершает гранты, переименование — нет."},
			{kind: "automated", target: "Gate425Tests/AwsMCPToolTests", expect: "aws_credential возвращает значения в ответе без файла; неверные аргументы не доходят до приложения."},
			{kind: "automated", target: "Gate425Tests/R2FormModelTests", expect: "Форма не подставляет секрет и токен при правке и отправляет только изменённое."},
			{kind: "automated", target: "Gate425Tests/R2SettingsFormattingTests", expect: "Подписи строк и ошибки не содержат значений секретов."},
		]
	},
	{
		id:          "kv"
		name:        "KV и переменные окружения"
		description: "Хранит именованные наборы ключей и значений. По запросу возвращает все значения источника или выбранные ключи."
		entryPoints: ["kv_env", "gate425 kv-env"]
		checks: [
			{kind: "automated", target: "Gate425Tests/KVEnvBrokerTests", expect: "Значения выдаются после одобрения и все или ни одного; замена или удаление источника завершает грант; в аудите только имена."},
			{kind: "automated", target: "Gate425Tests/KVEnvArgumentsTests", expect: "Нужен ровно один источник и допустимые имена ключей; export для shell сохраняет значения как есть."},
			{kind: "automated", target: "Gate425Tests/KVEnvHandlerTests", expect: "Приложение принимает операцию kv_env и отвечает в ожидаемой форме."},
			{kind: "automated", target: "Gate425Tests/KVMCPToolTests", expect: "kv_env отдаёт значения в ответе без файла; неверные аргументы не доходят до приложения."},
			{kind: "automated", target: "Gate425Tests/KVCatalogTests", expect: "Каталог называет источники и ключи без значений."},
			{kind: "automated", target: "Gate425Tests/KVSourceImporterTests", expect: "Импорт, замена и удаление меняют связку ключей и список согласованно; отказ ничего не пишет."},
			{kind: "automated", target: "Gate425Tests/KVEditFlowTests", expect: "Правка идёт под одним Touch ID; отмена сохраняет старые значения; переименование не трогает секрет."},
			{kind: "automated", target: "Gate425Tests/KVSourceStoreTests", expect: "Поиск по имени и UID точный; двусмысленное совпадение не выбирает первое."},
			{kind: "automated", target: "Gate425Tests/KVSourceRecordTests", expect: "Запись источника строго декодируется, имена нормализуются."},
			{kind: "automated", target: "Gate425Tests/KVCredentialTests", expect: "Набор ключей проверяется по именам, числу и значениям; повреждённые данные отклоняются."},
			{kind: "automated", target: "Gate425Tests/KVSecretSourceTests", expect: "Значения сохраняются, читаются и удаляются под учётной записью источника."},
			{kind: "automated", target: "Gate425Tests/KVFormModelTests", expect: "Форма не отправляется без имени и строк, пробелы в значениях сохраняются."},
			{kind: "automated", target: "Gate425Tests/KVSettingsFormattingTests", expect: "Подписи, копирование и ошибки показывают имена ключей, но не значения."},
			{kind: "automated", target: "Gate425UITests/HighRiskSourceUITests", match: "SavedKVValue", expect: "Сохранённое значение при правке скрыто, его можно показать и снова скрыть."},
		]
	},
	{
		id:          "backup"
		name:        "Резервная копия ключей"
		description: "На вкладке Backup владелец выгружает источники, защищённые Touch ID, с ключами, отметками риска и связанными метками в один зашифрованный файл. После записи файла вкладка показывает время и копирует полный SHA-256 по нажатию на сокращённую сумму. Восстановление по разовому ключу сохраняет существующие источники. В режиме Relay обе операции недоступны."
		entryPoints: ["Settings → Backup → Export Backup…", "Settings → Backup → Restore from Backup…"]
		checks: [
			{kind: "automated", target: "Gate425Tests/BackupServiceTests", expect: "Выгрузка читает всё под одним Touch ID; восстановление в пустое хранилище даёт те же записи и секреты; неверный ключ и изменённый файл не меняют ничего; существующее не перезаписывается; сбой посередине перечисляет восстановленное и нет; в файле нет открытых секретов и ключа восстановления; дата и контрольная сумма сохранённой выгрузки читаются из настроек."},
			{kind: "automated", target: "Gate425Tests/RecoveryKeyTests", expect: "Ключ восстановления читается без учёта регистра, пробелов и дефисов; опечатка отличается от чужого ключа; копия в буфере помечена скрытой и очищается."},
			{kind: "automated", target: "Gate425UITests/BackupUITests", expect: "Из настроек: выгрузка, сохранение файла, удаление источника, восстановление из файла по ключу; значение источника на месте."},
			{kind: "manual", expect: "На подписанной сборке: один лист Touch ID на выгрузку и один на восстановление, файл сохраняется и открывается через системные панели, восстановленный источник выдаёт доступ."},
		]
	},
	{
		id:          "source-groups"
		name:        "Группы источников"
		description: "На вкладке Labels владелец создаёт, изменяет и удаляет метки, выбирает их участников и задаёт предел размера группы. Метки для Kubernetes, Infisical, AWS и KV доступны и при выключенной выдаче групповых грантов. При включённой выдаче одно одобрение даёт отдельные гранты источникам общей метки того же уровня риска."
		entryPoints: ["Settings → Labels"]
		checks: [
			{kind: "automated", target: "Gate425Tests/SourceGroupSettingsTests", expect: "Предел размера группы сохраняется по завершении ввода; причины недоступности совпадают с проверкой выдачи; возврат уровня риска восстанавливает выбор метки."},
			{kind: "automated", target: "Gate425Tests/KVEnvBrokerTests", match: "[Gg]roup", expect: "Одно одобрение выдаёт отдельные гранты источникам группы; ошибка одного не оставляет частичных грантов."},
			{kind: "automated", target: "Gate425UITests/HighRiskSourceUITests", match: "SourceGroups|ManageSheet", expect: "На вкладке Labels меняется предел размера группы; участник назначается при правке метки, а сохранённая метка видна в списке."},
		]
	},
	{
		id:          "approvals"
		name:        "Подтверждение и сроки доступа"
		description: "Запрашивает Touch ID на этом Mac. Показывает ожидающие и действующие гранты и позволяет завершить доступ."
		entryPoints: ["Gate425", "status", "gate425 status", "Settings → Grants"]
		checks: [
			{kind: "automated", target: "Gate425Tests/GrantsTTLSettingsRenderTests", expect: "Подписи на вкладке Grants отражают фактические границы политики и сроки по умолчанию с группировкой цифр по локали."},
			{kind: "automated", target: "Gate425Tests/ApprovalWaitTests", expect: "Ожидание одобрения по умолчанию 180 с (выбор 60–600 с); клиент ждёт дольше самого долгого одобрения."},
			{kind: "automated", target: "Gate425Tests/ApprovalStartGateTests", expect: "Ожидание начинается только по разрешению своего запроса; отмена снимает его сразу."},
			{kind: "automated", target: "Gate425Tests/BroadGrantTests", expect: "Широкий доступ (admin, права сверх обычных) распознаётся с причиной и тяжестью; тяжёлый требует отметки перед Allow."},
			{kind: "automated", target: "Gate425Tests/AuthorizationRequestPanelRenderTests", expect: "Рисует варианты окна одобрения, в том числе запросы на 1, 6, 12 и 60 KV-ключей при ограниченном размере окна."},
			{kind: "automated", target: "Gate425Tests/GateOnlyAuthorizerTests", expect: "Тестовая подмена Touch ID выключена без своего флага запуска."},
			{kind: "automated", target: "Gate425Tests/BrokerTests", match: "^(ownerDeny(Issues|Cancels|Unknown|After|Denies)|denyIssues|noAnswer|unavailableIs)", expect: "Отказ и таймаут не выдают грант; Deny в приложении отклоняет всех, кто ждёт это одобрение."},
			{kind: "automated", target: "Gate425Tests/BrokerTests", match: "^(ttlRange|grantLifetime|brokerUsesExact|explicitSeconds|elevationLifetime|catalogTTL|catalogRereads|catalogPreserves|aLiveLoginExtends|aLongerLogin|grantExtensionLog|anExpiredGrant|expiredGrants)", expect: "Срок гранта берётся из настроек и ограничен политикой; живой грант продлевается большим ttl без нового одобрения, истёкший спрашивает заново."},
			{kind: "manual", expect: "На тестовом Mac подтвердить и отклонить запрос, затем вручную завершить грант."},
		]
	},
	{
		id:          "relay"
		name:        "Gate: приём запросов с других Mac"
		description: "Этот Mac, где импортированы источники, принимает входящие подключения сопряжённых Mac: окно сопряжения (Remote Macs), список подключённых Mac и их запросов в главном окне."
		entryPoints: ["Settings → Gate & Relays → Remote Macs"]
		checks: [
			{kind: "automated", target: "Gate425Tests/GateRelayCoordinatorTests", expect: "Сессия принимается только с верным доказательством; запрос relay-Mac доходит до брокера с именем этого Mac как хостом; при отвязке его гранты завершаются."},
			{kind: "automated", target: "Gate425Tests/RelayApprovalBudgetTests", expect: "Ожидающий запрос соблюдает дедлайн relay-вызова; после него грант не выдаётся."},
			{kind: "automated", target: "Gate425Tests/KVRelayGateTests", expect: "Пересланный kv_env доходит до брокера с именем relay-Mac; неверные аргументы отклоняются."},
			{kind: "automated", target: "Gate425Tests/AwsRelayGateTests", expect: "Пересланный aws_credential доходит до брокера с именем relay-Mac и пишется в журнал по профилю."},
			{kind: "automated", target: "Gate425Tests/RemoteMacsSettingsRenderTests", expect: "Окно Remote Macs с кодом сопряжения: рисуется в картинку без ошибки (с эталоном она не сравнивается)."},
			{kind: "manual", expect: "Сопрячь второй Mac, выполнить через него запрос, затем отвязать его и проверить, что запрос больше не проходит."},
		]
	},
	{
		id:          "relay-client"
		name:        "Relay: пересылка запросов на другой Mac"
		description: "В режиме Relay этот Mac находит gate-Mac по Bonjour, сопрягается с ним сам (исходящее подключение) и пересылает ему запросы агента. Состояние связи показано в главном окне и в Settings → Gate & Relays."
		entryPoints: ["Settings → Gate & Relays → Use gate on another Mac"]
		checks: [
			{kind: "automated", target: "Gate425Tests/RelayClientCoordinatorTests", expect: "Клиент пересылает запрос по сессии и возвращает ответ; без найденного gate запрос завершается ошибкой, состояние — Unreachable; попытки повторяются до отвязки."},
			{kind: "automated", target: "Gate425Tests/RelayRequestHandlerTests", expect: "В режиме Relay операции уходят на gate с личностью клиента и причиной; сроки согласуются со старыми версиями."},
			{kind: "automated", target: "Gate425Tests/KVRelayHandlerTests", expect: "Пересылка kv_env возвращает ответ или код отказа gate."},
			{kind: "automated", target: "Gate425Tests/AwsRelayHandlerTests", expect: "Пересылка aws_credential возвращает ответ gate."},
			{kind: "automated", target: "Gate425Tests/RelayMainWindowRenderTests", expect: "Состояния главного окна в режиме Relay: рисуется в картинку без ошибки (с эталоном она не сравнивается)."},
			{kind: "manual", expect: "Выполнить один локальный и один relay-запрос на связке relay-Mac и gate-Mac, затем отключить gate и проверить состояние соединения."},
		]
	},
	{
		id:          "relay-mixed"
		name:        "Смешанный режим: пересылка и свои источники"
		description: "Этот Mac пересылает запросы на gate-Mac, но запрос с именем добавленного здесь источника обслуживает сам: окно одобрения и грант остаются здесь. catalog и status дополняют ответ gate локальными источниками и грантами, в том числе когда gate недоступен."
		entryPoints: ["Settings → Gate & Relays → Use gate on another Mac, plus sources on this Mac"]
		checks: [
			{kind: "automated", target: "Gate425Tests/MixedRequestHandlerTests", expect: "Локально идут только запросы с именем своей записи (GitHub App, Infisical, Kubernetes, AWS/R2, KV); catalog и status объединяются и отвечают без gate; выход из режима завершает локальные гранты."},
			{kind: "manual", expect: "В смешанном режиме добавить GitHub App, получить по его имени токен при выключенном gate-Mac, затем переключить режим и проверить, что грант завершён."},
		]
	},
	{
		id:          "pairing"
		name:        "Сопряжение Mac и защищённый канал"
		description: "Два Mac сопрягаются сравнением восьмизначного кода на обоих экранах; дальше связь идёт по TLS с общим ключом."
		entryPoints: ["Settings → Gate & Relays"]
		checks: [
			{kind: "automated", target: "Gate425Tests/ApprovalPairingTests", expect: "Код одинаков на обеих сторонах только без подмены; окно даёт 3 попытки и 120 с; до совпадения секреты не передаются."},
			{kind: "automated", target: "Gate425Tests/ApprovalTLSTests", expect: "Подключается только сопряжённый ключ; слушатели принимают лишь соседей по локальной сети."},
			{kind: "automated", target: "Gate425Tests/ApprovalFramingTests", expect: "Кадры канала собираются по частям; слишком большие, мусорные и чужой версии отклоняются."},
			{kind: "automated", target: "Gate425Tests/RelayFrameTests", expect: "Запросы и ответы relay кодируются в пределах лимита кадра."},
			{kind: "automated", target: "Gate425Tests/PairedGateServerStoreTests", expect: "Сопряжённый gate сохраняется и удаляется; режим по умолчанию — gate."},
			{kind: "automated", target: "Gate425Tests/PairedRelayStoreTests", expect: "Сопряжённые relay-Mac добавляются и удаляются."},
		]
	},
	{
		id:          "agent-interface"
		name:        "Интерфейс для агентов"
		description: "Предоставляет MCP-каталог источников и инструментов. Для GitHub, Infisical и Kubernetes предлагает выдачу результата в файл. Команда ping (только в сборке с флагом GATE425_CLI_COMMANDS) проверяет связь с приложением."
		entryPoints: ["gate425 mcp", "catalog", "gate425 ping", "Settings → MCP"]
		checks: [
			{kind: "automated", target: "Gate425Tests/CLIProtocolTests", expect: "MCP-сервер объявляет инструменты, проверяет аргументы и раскрывает presets прав; ошибки канала становятся ошибками инструмента."},
			{kind: "automated", target: "Gate425Tests/MCPTokenFileDeliveryTests", expect: "Файлы токенов доступны только владельцу и пишутся атомарно; в тексте ответа токена нет."},
			{kind: "automated", target: "Gate425Tests/MCPToolsViewTests", expect: "Список инструментов в Settings строится из определений MCP-сервера, команды регистрации ведут к установленному приложению."},
			{kind: "automated", target: "Gate425Tests/MCPResumeTests", expect: "Сервер перезапускает себя только после замены бинарника, сохраняет состояние сессии и запускает копию, наследующую песочницу, которая лежит в собранном приложении."},
			{kind: "automated", target: "Gate425Tests/AgentChannelSocketTests", expect: "Сокет и каталог закрыты от других пользователей; непроверенная сторона отвергается; второй сервер не стартует."},
			{kind: "automated", target: "Gate425Tests/AgentChannelFramingTests", expect: "Кадры локального канала ограничены по размеру; обрезанные и неизвестные запросы отклоняются."},
			{kind: "automated", target: "Gate425Tests/AgentChannelProcessorTests", expect: "Неверный запрос получает понятную ошибку; таймаут операции длиннее ожидания одобрения."},
		]
	},
	{
		id:          "broker"
		name:        "Брокер, гранты и политика"
		description: "Определяет, какой клиент спрашивает, применяет политику и ведёт гранты: login и elevation."
		entryPoints: ["policy/gate425.cue"]
		checks: [
			{kind: "automated", target: "Gate425Tests/BrokerTests", expect: "Login на владельца общий для AI-агентов и переиспользуется; повышение прав одобряется отдельно; конец последнего гранта сбрасывает ключ и кеш."},
			{kind: "automated", target: "Gate425Tests/AgentClientIdentificationTests", expect: "Клиент определяется по цепочке процессов; разные приложения-хосты получают разные ключи клиента, неопознанный процесс — свой."},
			{kind: "automated", target: "Gate425Tests/PolicyTests", expect: "Повреждённая политика запрещает всё; права сверх обычного набора считаются повышением; сроки ограничены потолком."},
		]
	},
	{
		id:          "source-storage"
		name:        "Хранение ключей и переименование"
		description: "Мастер-секреты лежат в связке ключей под Touch ID; сбой записи не должен терять старое значение."
		entryPoints: ["Settings → Sources"]
		checks: [
			{kind: "automated", target: "Gate425Tests/VaultTests", expect: "Принимается только RSA-ключ от 2048 бит; копии в памяти затираются; App JWT подписывается; неудачная ротация оставляет прежний ключ."},
			{kind: "automated", target: "Gate425Tests/SourceStorageTests", expect: "Сбой добавления, правки или удаления не теряет прежнюю запись; удаление можно повторить."},
			{kind: "automated", target: "Gate425Tests/CredentialRenameTests", expect: "Переименование Infisical и Kubernetes идёт под Touch ID, занятые имена отклоняются."},
		]
	},
	{
		id:          "token-files"
		name:        "Токены в файлах (delivery=file)"
		description: "Gate425.app пишет файлы токенов в подпапку gate425-tokens внутри папки, которую человек выбрал в Settings → MCP (доступ сохраняется между запусками), и удаляет просроченные. Если папка не выбрана, при первом запуске приложение один раз показывает окно с объяснением, выбором папки и кнопкой Later. Пока папка не выбрана, запрос отклоняется до одобрения и выпуска токена. Пути в usage экранированы для shell."
		entryPoints: ["Settings → MCP → Token files", "Окно первого запуска", "github_token", "infisical_token", "kubernetes_token", "gate425 infisical-token"]
		checks: [
			{kind: "automated", target: "Gate425Tests/TokenFileDeliveryHandlerTests", expect: "Без папки отказ до брокера; с папкой файлы пишутся приложением, в ответе только пути; в relay файлы пишет Mac агента."},
			{kind: "automated", target: "Gate425Tests/TokenFolderStoreTests", expect: "Выбранная папка сохраняется, при смене из старой удаляются только файлы Gate425, просроченные файлы чистятся при запуске."},
			{kind: "automated", target: "Gate425Tests/TokenFolderPromptTests", expect: "Окно первого запуска открывается только без выбранной папки и один раз за установку: любое закрытие, включая выход из приложения, запоминается."},
			{kind: "automated", target: "Gate425UITests/TokenFolderPromptUITests", expect: "Окно первого запуска открывает выбор папки и закрывается по Later; без отдельного аргумента тестовый запуск его не показывает."},
			{kind: "automated", target: "Gate425Tests/EntitlementsTests", expect: "Ни в одном entitlements-файле нет temporary-exception."},
			{kind: "manual", expect: "В подписанной сборке выбрать папку, перезапустить приложение, получить токен с delivery=file и прочитать его из агента командами из usage."},
		]
	},
	{
		id:          "main-window"
		name:        "Источники и главное окно"
		description: "Вкладка Sources ищет по имени, UID, метке, хосту и имени ключа. Единый лист Add Source переключается между пятью видами источников, а редактирование открывает лист конкретного вида. Щелчок по имени источника, UID или имени ключа KV копирует точное значение. В главном окне видны гранты с фильтрами, сохранённые аватарки GitHub App, запросы и подключённые relay Mac."
		entryPoints: ["Settings → Sources", "Settings → Sources → Add Source…", "Open Gate425"]
		checks: [
			{kind: "automated", target: "Gate425Tests/SourcesSearchTests", expect: "Поиск работает вместе с фильтром вида источника; имена и UID копируются без подписей, несколько имён KV-ключей можно скопировать через пробел."},
			{kind: "automated", target: "Gate425Tests/GrantsWindowRenderTests", expect: "Аватар соответствует ID выдавшего грант GitHub App; главное окно рисуется в картинку."},
			{kind: "automated", target: "Gate425Tests/GrantDetailViewRenderTests", expect: "Карточка гранта: рисуется в картинку без ошибки (с эталоном она не сравнивается)."},
			{kind: "automated", target: "Gate425Tests/GrantsModelAttentionTests", expect: "Внимание привлекается один раз на каждый новый запрос."},
		]
	},
	{
		id:          "high-risk-sources"
		name:        "Источники высокого риска"
		description: "Любой источник (GitHub App, Kubernetes, Infisical, AWS и R2, KV) можно отметить высоким риском при добавлении и при редактировании. Первое обращение требует явного одобрения с предупреждением об источнике; после этого одобрение используется до конца отдельного срока для высокого риска (Settings → Grants, по умолчанию 3600 с, не меньше 720 с); отметка никогда не удлиняет грант по сравнению с обычным."
		entryPoints: ["Settings → Sources → Add Source → High-risk secret", "Settings → Sources → Edit → High-risk secret", "Settings → Grants → High-risk grant duration"]
		checks: [
			{kind: "automated", target: "Gate425Tests/HighRiskSourceTests", expect: "На всех путях одобрение с предупреждением переиспользуется до конца гранта; отметка переживает добавление и правку."},
			{kind: "automated", target: "Gate425Tests/HighRiskDurationTests", expect: "Грант высокого риска живёт свой срок, не дольше обычного и не продлевается без нового одобрения."},
			{kind: "automated", target: "Gate425Tests/HighRiskApprovalTests", expect: "Изменение отметки завершает прежний грант; новое одобрение получает предупреждение и дальше переиспользуется."},
			{kind: "automated", target: "Gate425Tests/KVHighRiskTests", expect: "KV-источник высокого риска одобряется один раз, в том числе через relay."},
			{kind: "automated", target: "Gate425Tests/KVHighRiskStubAuthorizerTests", expect: "Deny в окне отклоняет запрос и показывает предупреждение; Allow оставляет переиспользуемый грант."},
			{kind: "automated", target: "Gate425Tests/HighRiskRenderTests", expect: "Настройки, предупреждение и окно одобрения рисуются; текст называет срок гранта."},
			{kind: "automated", target: "Gate425UITests/HighRiskSourceUITests", expect: "Строка High-risk secret есть во всех окнах добавления; значок появляется и снимается через Edit; окно одобрения показывает предупреждение и срок."},
		]
	},
	{
		id:          "history"
		name:        "История запросов"
		description: "Записывает результат запроса, источник, клиента и заявленную причину в локальную историю. Главное окно показывает запросы текущего запуска. В деталях запроса можно скопировать имя источника или владельца, когда они известны."
		entryPoints: ["Recent Requests", "History"]
		checks: [
			{kind: "automated", target: "Gate425Tests/HistoryStoreTests", expect: "Записи сохраняются и удаляются по сроку хранения; старые файлы базы мигрируют; сбой базы не ломает выдачу."},
			{kind: "automated", target: "Gate425Tests/HistoryRefusalAndMappingTests", expect: "Каждая выдача и отказ дают ровно одну строку."},
			{kind: "automated", target: "Gate425Tests/RecentRequestDetailTests", expect: "Недавний запрос хранит, как он обслужен, scope, причину и клиента."},
			{kind: "automated", target: "Gate425Tests/BrokerTests", match: "^(theAuditRecord|recentRequestsRing)", expect: "Аудит хранит отпечаток токена, но не токен; список недавних запросов ограничен 20."},
		]
	},
	{
		id:          "app-ui"
		name:        "Оболочка приложения"
		description: "Заголовок окна, значок в Dock и семь вкладок настроек. About показывает версию, сборку, способ защиты ключей, предел политики и ссылку на репозиторий. Щелчок копирует показанную версию или строку сборки."
		entryPoints: ["Settings → Gate & Relays → Show in Dock", "Settings → About"]
		checks: [
			{kind: "automated", target: "Gate425UITests/SettingsScreensUITests", expect: "Вкладки и листы настроек, копирование и метки проверяются через интерфейс; снимки сохраняются в двух темах."},
			{kind: "automated", target: "Gate425Tests/UIFormattingTests", expect: "Сроки, scope, коды сопряжения и тексты ошибок форматируются по заданным образцам."},
			{kind: "automated", target: "Gate425Tests/TitleBarDoubleClickTests", expect: "Системная настройка двойного клика переводится в свернуть, увеличить или ничего."},
			{kind: "automated", target: "Gate425UITests/TitleBarDoubleClickUITests", expect: "Двойной клик по заголовку следует системной настройке; кнопки окна остаются доступны."},
			{kind: "automated", target: "Gate425Tests/MenuBarSettingsRenderTests", expect: "Изображения панелей настроек в светлой и тёмной темах содержат видимые элементы."},
			{kind: "automated", target: "Gate425Tests/AboutSettingsTests", expect: "Вкладка About открывается по сохранённому значению; ссылка ведёт на https://github.com/venus-8/gate425; изображения панели в светлой и тёмной темах содержат видимые элементы."},
			{kind: "automated", target: "Gate425Tests/ShowInDockSettingTests", expect: "Show in Dock по умолчанию выключен и сохраняется."},
			{kind: "automated", target: "Gate425Tests/VersionLineTests", expect: "Строка версии собирается из номера, сборки и ревизии."},
			{kind: "automated", target: "Gate425Tests/VersionClipboardTests", expect: "Копирование версии пишет точную строку в буфер обмена."},
		]
	},
]

_unique: true & list.UniqueItems([for feature in features {feature.id}])

testPlan: [for item in features for check in item.checks {{
	feature: item.id
	kind:    check.kind
	expect:  check.expect
	if check.kind == "automated" {
		target: check.target
		if check.match != _|_ {
			match: check.match
		}
	}
}}]
