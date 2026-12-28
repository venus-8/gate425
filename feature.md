# Что умеет Gate425

Файл создаёт `make features` из [каталога CUE](features/features.cue) и файлов тестов, руками его не правят.
Имена тестов взяты из кода. Это список того, что проверяется, а не результат прогона.

| Фича | Что делает | Где найти |
| --- | --- | --- |
| GitHub Apps | Выпускает токен установки GitHub App с указанными репозиториями и правами. По умолчанию использует кеш, только если до истечения токена больше 45 минут. В MCP github_token параметр min_remaining_minutes задаёт свой минимум от 1 до 59 минут включительно. Поле cached показывает, выдан ли токен из кеша. Срок гранта задаётся отдельно в секундах через ttl_seconds или --ttl-seconds. Для повышенных прав, например записи в workflows, требуется отдельное одобрение. Команды CLI github-token и git-credential (git credential helper) есть только в сборке с флагом GATE425_CLI_COMMANDS. | `github_token`, `repositories`, `gate425 github-token`, `gate425 git-credential` |
| Infisical | Получает токен импортированной machine identity и выдаёт секреты проекта через CLI. | `infisical_token`, `gate425 infisical-token`, `gate425 infisical-secrets` |
| Kubernetes | Из импортированного kubeconfig выпускает короткоживущий токен для указанного ServiceAccount и namespace. Поддерживает выдачу kubeconfig файлом. | `kubernetes_token` |
| AWS и Cloudflare R2 | После одобрения возвращает данные выбранного импортированного профиля. CLI поддерживает credential_process и переменные AWS для shell. | `aws_credential`, `gate425 aws-credential`, `gate425 aws-env` |
| KV и переменные окружения | Хранит именованные наборы ключей и значений. По запросу возвращает все значения источника или выбранные ключи. | `kv_env`, `gate425 kv-env` |
| Резервная копия ключей | На вкладке Backup владелец выгружает источники, защищённые Touch ID, с ключами, отметками риска и связанными метками в один зашифрованный файл. После записи файла вкладка показывает время и копирует полный SHA-256 по нажатию на сокращённую сумму. Восстановление по разовому ключу сохраняет существующие источники. В режиме Relay обе операции недоступны. | `Settings → Backup → Export Backup…`, `Settings → Backup → Restore from Backup…` |
| Группы источников | На вкладке Labels владелец создаёт, изменяет и удаляет метки, выбирает их участников и задаёт предел размера группы. Метки для Kubernetes, Infisical, AWS и KV доступны и при выключенной выдаче групповых грантов. При включённой выдаче одно одобрение даёт отдельные гранты источникам общей метки того же уровня риска. | `Settings → Labels` |
| Подтверждение и сроки доступа | Запрашивает Touch ID на этом Mac. Показывает ожидающие и действующие гранты и позволяет завершить доступ. | `Gate425`, `status`, `gate425 status`, `Settings → Grants` |
| Gate: приём запросов с других Mac | Этот Mac, где импортированы источники, принимает входящие подключения сопряжённых Mac: окно сопряжения (Remote Macs), список подключённых Mac и их запросов в главном окне. | `Settings → Gate & Relays → Remote Macs` |
| Relay: пересылка запросов на другой Mac | В режиме Relay этот Mac находит gate-Mac по Bonjour, сопрягается с ним сам (исходящее подключение) и пересылает ему запросы агента. Состояние связи показано в главном окне и в Settings → Gate & Relays. | `Settings → Gate & Relays → Use gate on another Mac` |
| Смешанный режим: пересылка и свои источники | Этот Mac пересылает запросы на gate-Mac, но запрос с именем добавленного здесь источника обслуживает сам: окно одобрения и грант остаются здесь. catalog и status дополняют ответ gate локальными источниками и грантами, в том числе когда gate недоступен. | `Settings → Gate & Relays → Use gate on another Mac, plus sources on this Mac` |
| Сопряжение Mac и защищённый канал | Два Mac сопрягаются сравнением восьмизначного кода на обоих экранах; дальше связь идёт по TLS с общим ключом. | `Settings → Gate & Relays` |
| Интерфейс для агентов | Предоставляет MCP-каталог источников и инструментов. Для GitHub, Infisical и Kubernetes предлагает выдачу результата в файл. Команда ping (только в сборке с флагом GATE425_CLI_COMMANDS) проверяет связь с приложением. | `gate425 mcp`, `catalog`, `gate425 ping`, `Settings → MCP` |
| Брокер, гранты и политика | Определяет, какой клиент спрашивает, применяет политику и ведёт гранты: login и elevation. | `policy/gate425.cue` |
| Хранение ключей и переименование | Мастер-секреты лежат в связке ключей под Touch ID; сбой записи не должен терять старое значение. | `Settings → Sources` |
| Токены в файлах (delivery=file) | Gate425.app пишет файлы токенов в подпапку gate425-tokens внутри папки, которую человек выбрал в Settings → MCP (доступ сохраняется между запусками), и удаляет просроченные. Если папка не выбрана, при первом запуске приложение один раз показывает окно с объяснением, выбором папки и кнопкой Later. Пока папка не выбрана, запрос отклоняется до одобрения и выпуска токена. Пути в usage экранированы для shell. | `Settings → MCP → Token files`, `Окно первого запуска`, `github_token`, `infisical_token`, `kubernetes_token`, `gate425 infisical-token` |
| Источники и главное окно | Вкладка Sources ищет по имени, UID, метке, хосту и имени ключа. Единый лист Add Source переключается между пятью видами источников, а редактирование открывает лист конкретного вида. Щелчок по имени источника, UID или имени ключа KV копирует точное значение. В главном окне видны гранты с фильтрами, сохранённые аватарки GitHub App, запросы и подключённые relay Mac. | `Settings → Sources`, `Settings → Sources → Add Source…`, `Open Gate425` |
| Источники высокого риска | Любой источник (GitHub App, Kubernetes, Infisical, AWS и R2, KV) можно отметить высоким риском при добавлении и при редактировании. Первое обращение требует явного одобрения с предупреждением об источнике; после этого одобрение используется до конца отдельного срока для высокого риска (Settings → Grants, по умолчанию 3600 с, не меньше 720 с); отметка никогда не удлиняет грант по сравнению с обычным. | `Settings → Sources → Add Source → High-risk secret`, `Settings → Sources → Edit → High-risk secret`, `Settings → Grants → High-risk grant duration` |
| История запросов | Записывает результат запроса, источник, клиента и заявленную причину в локальную историю. Главное окно показывает запросы текущего запуска. В деталях запроса можно скопировать имя источника или владельца, когда они известны. | `Recent Requests`, `History` |
| Оболочка приложения | Заголовок окна, значок в Dock и семь вкладок настроек. About показывает версию, сборку, способ защиты ключей, предел политики и ссылку на репозиторий. Щелчок копирует показанную версию или строку сборки. | `Settings → Gate & Relays → Show in Dock`, `Settings → About` |

## GitHub Apps

**`GitHubProviderTests`** — Установка ищется у пользователя, затем у организации; выпуск токена передаёт заданные репозитории и права; токен переиспользуется из кеша, отзывается при завершении гранта и не попадает в описания объектов.

- `userInstallationLookupSucceeds`
- `orgFallbackAfterUser404`
- `bothInstallationLookups404IsNotInstalled`
- `scopedBodySendsRepositoriesAndPermissions`
- `ownerWideOmitsRepositories`
- `omittedPermissionsWhenNoneGiven`
- `non2xxCarriesStatusAndGitHubMessage`
- `tokenCacheReusesAboveDefaultMinimum`
- `tokenCacheMissesAtFortyFiveMinuteEdge`
- `explicitMinimumOverridesDefaultAndIsInclusive`
- `tooShortFreshTokenFailsWithoutRetry`
- `installationIDIsReusedPerOwner`
- `firstInstalledAppInListOrderServesTheOwner`
- `twoInstalledAppsTheFirstInTheListWins`
- `noAppInstalledIsNotInstalledAndCachesNothing`
- `aFailureOtherThanNotInstalledStopsTheLookup`
- `noAppsIsNotConfigured`
- `preferredAppNotInstalledNamesTheAppAndDoesNotFallBack`
- `preferredAppUsesOnlyThatAppEvenWhenAnotherIsFirst`
- `tokenDescriptionRedactsTheSecret`
- `listInstallationRepositoriesPaginatesTwoPages`
- `listInstallationRepositoriesTruncatesAtCap`
- `listInstallationRepositoriesFlagsOnlyOmittedNames`
- `listAccessibleRepositoriesUsesCachedTokenWhenPresent`
- `endGrantRevokesLowLifetimeAndReplacedTokens`
- `endGrantSkipsAlreadyExpiredTokens`
- `failingRevokeDoesNotThrowFromEndGrant`
- `mintAfterEndedRevokesAndThrows`

**`GitHubAppsTests`** — Несколько App хранятся раздельно; повторный импорт того же App ID меняет ключ; неоднозначные имена отклоняются; старая одиночная настройка мигрирует один раз.

- `fingerprintIsWhatGitHubsOpenSSLCommandPrints`
- `twoAppsAreListedInImportOrderEachWithItsOwnItem`
- `importRecordsTheKeysSizeFingerprintAndDate`
- `oneTouchIDContextLoadsEveryBiometricAppAndEachSignsAsItself`
- `importingAnAppIDAlreadyListedRotatesThatAppsKey`
- `replacingChecksTheTargetBeforeAnything`
- `renameSetsAndClearsTheAliasOnly`
- `importsRejectNewAmbiguousSelectorsBeforeWritingAKey`
- `renameRejectsNewConflictsAndRepairsExistingConflicts`
- `removeDeletesTheItemTheRecordAndTheLoadedKey`
- `touchIDMacImportsABiometricApp`
- `macWithoutTouchIDRefusesTheImportWithNoBiometry`
- `theLegacyBiometricAppBecomesAppOneWithoutAKeychainRead`
- `aLegacyAppOfAnUnknownAtRestModeIsNotMigrated`
- `migrationHappensOnceAndOnlyWhenAnAppWasConfigured`
- `aRewrittenListKeepsOnlyWellFormedDistinctRecords`
- `aStoredRecordOfARetiredAtRestModeIsLeftOutAndRewrittenAwayByTheNextSave`

**`GitHubAppCheckTests`** — Проверка App выпускает тестовый токен и отзывает его; чужой App ID, отсутствие установок и ошибка выпуска дают неуспешный отчёт.

- `checkSucceedsAndRevokesTheTestToken`
- `checkDiscardsTheReportWhenTheSigningKeyRotatesDuringGitHubResponse`
- `legacyAppCanBeCheckedOnItsFirstUnlock`
- `checkFailsWhenGitHubAppIDDoesNotMatchTheRecord`
- `checkFailsWhenNotInstalledAnywhere`
- `checkFailsWhenMintFails`
- `checkReportsRevokeFailureAndNeverReturnsTheToken`
- `keysAreDroppedWhenNoLiveGrantAndKeptWhenOneLives`
- `clientGetAppListInstallationsAndRevoke`

**`GitHubAppCheckStoreTests`** — Отчёт проверки сохраняется и отбрасывается при смене ключа или App ID; токенов в нём нет.

- `keepsReportAcrossNewViewRead`
- `hidesAfterFingerprintChange`
- `dropsOnRemove`
- `skipsStoreWithoutASignatureAndPreservesFailureFeedback`
- `lateOldReportCannotReplaceCurrentKeyReport`
- `rejectsReportAfterAppIDChangesEvenWithTheSameKey`
- `reportCarriesNoTokenValues`

**`GitHubAppImportModelTests`** — Выбор файла ключа ничего не импортирует; импорт идёт один раз по подтверждению, при ошибке форма сохраняется.

- `pickingTheKeyDoesNotImport`
- `submitImportsOnceAndReturnsTheChosenAvatar`
- `submitWithoutKeyOrAppIDDoesNothing`
- `failedImportKeepsTheFormAndReportsTheError`
- `avatarStoreReplaceSetsChangesAndRemoves`
- `avatarLoadFromFileAcceptsImagesOnly`

**`PasswordApprovalTests`** — На Mac без биометрии App и все прочие источники (Infisical, Kubernetes, AWS/R2, KV) добавляются и одобряются паролем только при включённой настройке Allow password approval; выключенная настройка отклоняет их; одобрение паролем никогда не открывает секрет под Touch ID.

- `onlyAPasswordRecordGetsUserPresenceAndTheOwnerAuthenticationPolicy`
- `aPasswordItemIsInsertedAndNeverUpdatesAnExistingOne`
- `thePasswordSwitchIsOffUntilSet`
- `aMacWithoutBiometryImportsAPasswordAppOnlyWithTheSwitchOn`
- `aMacWithBiometryImportsABiometricAppWhateverTheSwitchSays`
- `aBiometricAppIsNotReplacedByAPasswordOne`
- `aPasswordUnlockReadsOnlyPasswordItems`
- `aBiometricKeyInMemoryIsOutOfAPasswordGrantsReach`
- `rewritingARecordToPasswordOpensNothing`
- `turningTheSwitchOffRefusesPasswordApps`
- `withBiometryAPasswordAppIsApprovedByTouchID`
- `theRuleForEverySecretType`
- `aSettingsActionNeverAsksThePasswordForABiometricItem`
- `aNewPasswordItemThatCannotBeReadBackIsRemoved`
- `aStoredRecordWithoutAModeIsBiometric`
- `everyImporterStoresAPasswordItemOnAPasswordMacAndNothingWithTheSwitchOff`
- `kubernetesInfisicalAndAWSAreApprovedByPassword`
- `withTheSwitchOffAPasswordClusterIsRefused`
- `aBiometricClusterStaysTouchIDOnAMacWithoutIt`
- `aPasswordClusterGrantNeverServesATouchIDRequest`
- `aPasswordApprovalUnlocksAgainAndBindsTheGrantToPasswordApps`
- `aPasswordGrantNeverServesOrWidensIntoATouchIDOne`
- `aPasswordAppWithTheSwitchOffIsNoAuthorizer`
- `aPasswordNeverOpensAnythingOnceBiometryIsThere`
- `biometryReturningBeforeAllowRefusesThePassword`
- `withTheSwitchOffALivePasswordGrantIsNotExtended`
- `aPasswordAppSaysPassword`

**`GitHubAppAvatarTests`** — Аватар App запрашивается только по числовому App ID и сохраняется локально.

- `urlAcceptsDigitsOnly`
- `fetchReturnsPNGAndRequestsTheAppIDPath`
- `fetchTreatsAMissAsMissing`
- `invalidAppIDDoesNotUseTheSession`
- `storeRoundTrip`

**`BrokerTests`** — Брокер выбирает нужный App без подмены другим; repositories отвечает только по живому гранту и без токена.

- `ownerWideRequestMintsWithoutRepositories`
- `ownerWideRequestWithinNormalTakesTheRequestedLifetime`
- `ownerWideRequestAtAdminStaysElevated`
- `pendingGitHubApprovalShowsEffectiveLoginCoverage`
- `pendingGitHubElevationShowsCombinedScopeAndExistingExpiry`
- `appByIdAndByAliasResolves`
- `statusListsAutomaticAndNamedGrantsForTheSameResolvedApp`
- `ambiguousAppSelectorsAreRejectedBeforeApproval`
- `appIDAndAliasOnTheSameRecordAreOneMatch`
- `unknownAppIsBadRequestNamingCatalog`
- `appNotInstalledNamesTheAppAndDoesNotFallBack`
- `namedAppGetsItsOwnLogin`
- `githubTokenOverTheChannel`
- `repositoriesWithoutLiveGrantRefusesAndSkipsAuthorizer`
- `repositoriesWithLiveGrantListsNamesWithoutApprovalOrToken`
- `repositoriesMintStaysInsideApprovedElevationScope`
- `repositoriesPaginationAcrossTwoPagesIsTruncatedAtCap`
- `reposListReachesPolicyAndMint`
- `hasLiveGitHubGrantIgnoresInfisical`
- `endGitHubGrantsLeavesAnInfisicalGrantLive`

**`CLIProtocolTests`** — Команды github-token и git credential разбирают аргументы и атрибуты; неподдерживаемые запросы отклоняются.

- `credentialParsesPathAttributes`
- `credentialStripsLeadingSlashAndGitSuffix`
- `credentialURLFormFillsMissingFields`
- `credentialExplicitAttributesWinOverURL`
- `credentialMissingPathIsUnsupported`
- `credentialMissingHostIsUnsupported`
- `credentialNonGitHubHostIsUnsupported`
- `credentialNonHTTPSIsUnsupported`
- `credentialIgnoresUnknownKeys`
- `credentialSuccessOutputIsExact`
- `githubTokenParsesRepoPermissionTTLAndReason`
- `githubTokenParsesOwnerWide`
- `githubTokenSecondsAreCanonicalAndConflictingUnitsFail`
- `githubTokenRejectsMissingReason`
- `githubTokenRejectsBothRepoAndOwner`
- `githubTokenRejectsBadRepoShape`
- `githubTokenExtractsTokenFromResult`

## Infisical

**`InfisicalClientTests`** — Вход и отзыв идут на заданный хост, перенаправления отклоняются, токен переиспользуется и отзывается при завершении гранта.

- `loginRequestShapeAndDecode`
- `loginOmitsNilOrganizationSlug`
- `non2xxCarriesInfisicalMessage`
- `redirectIsRefusedAndStubSeesOneRequest`
- `revokeRequestShape`
- `fetchSecretReturnsSecretValueOn200`
- `fetchSecretNon2xxIsMissWithInfisicalMessage`
- `fetchSecretEmptyValueIsMiss`
- `fetchSecretRedirectIsMissAndStubSeesOneRequest`
- `minterReusesWithinWindowThenRelogins`
- `minterSingleFlightSharesOneLogin`
- `endGrantRevokesLiveTokensAndBlocksFurtherMint`
- `failingRevokeDoesNotThrowFromEndGrant`
- `endGrantDuringLoginRevokesMintAndThrows`

**`InfisicalHostTests`** — Принимаются только допустимые адреса хоста, из них строятся адреса входа и отзыва.

- `acceptsValidHosts`
- `refusesInvalidHosts`
- `buildsLoginAndRevokeURLsForCloud`
- `buildsLoginAndRevokeURLsForSelfHostedPrefix`

**`InfisicalStoreTests`** — Запись identity читается обратно, секрет не попадает в описания, логин идёт на хост из защищённой записи.

- `credentialJSONRoundTrip`
- `credentialAliasRoundTripAndMissingFieldIsNil`
- `emptySlugBecomesNil`
- `descriptionRedactsSecretAndToken`
- `recordDecodeRefusesMismatchedKeychainAccount`
- `recordDecodeAcceptsMatchingAccount`
- `resolveCases`
- `secretSourceRoundTripUsesBlobHost`

**`InfisicalIdentityImporterTests`** — Неверный ввод отклоняется до Touch ID; отмена ничего не сохраняет; замена завершает гранты.

- `badHostRefusedBeforeTouchID`
- `emptyClientIdRefusedBeforeTouchID`
- `emptyClientSecretRefusedBeforeTouchID`
- `noBiometryThrowsAndStoresNothing`
- `touchIDDeniedStoresNothing`
- `successStoresBlobAndUpsertsRecord`
- `defaultHostWhenBlank`
- `revealReadsPersistedClientSecretUnderFreshTouchID`
- `replaceKeepsIdOverwritesKeychainAndEndsGrants`
- `replaceUnknownIdRefusesBeforeStore`
- `replacementKeepsRulesWhenBlankAndAcceptsAnExplicitEmptyList`
- `malformedRuleIsRefusedBeforeTouchID`

**`InfisicalSecretsArgumentsTests`** — Запрос секретов разбирается строго; отсутствующие значения дают ошибку без значений; export для shell квотируется.

- `happyPathParsesWireArgs`
- `unknownKeyIsRefused`
- `missingFieldIsRefused`
- `emptyValueIsRefused`
- `unknownItemKeyIsRefused`
- `requestArrayFromJSONFileShape`
- `nonArrayRequestFileIsRefused`
- `cliFormattingSecretsIsExitZeroShape`
- `cliFormattingMissingIsNonZeroShapeWithoutValues`
- `shellFlagsAcceptStdinAndSh`
- `shellFlagsStillRequireRequest`
- `shellExportQuotesAndSorts`
- `shellExportRefusesANonIdentifier`

**`InfisicalSecretsBrokerTests`** — Секреты выдаются все или ни одного; ограниченная identity проверяет каждое расположение и не отдаёт токен наружу.

- `duplicateOutputNamesAreRejectedDuringArgumentValidation`
- `allHitsReturnSecretsMap`
- `markingSourceHighRiskStopsAnInFlightUnrestrictedRead`
- `aHighRiskIdentityReusesApprovalOnEveryRead`
- `oneMissReturnsOnlyMissingAndDropsSuccessfulValues`
- `restrictedGrantChecksEveryLocationAndKeepsTheTokenInternal`
- `infisicalRulesCompareExactUnicodeBytes`

**`InfisicalSettingsRenderTests`** — Изображения листа Add Source для Infisical в обеих темах содержат видимые элементы; контраст текста отключённой кнопки не ниже 3:1.

- `rendersTheAddSourceSheet`
- `disabledPrimaryTextHasAtLeastThreeToOneContrast`

**`BrokerTests`** — Грант отдельный на каждую identity и не смешан с GitHub; удалённая или подменённая запись не выдаёт токен.

- `infisicalPreservesNonHourRequestSeconds`
- `infisicalLoginIsPerIdentityAndDoesNotShareAGitHubGrant`
- `infisicalResolveRefusals`
- `infisicalUnavailableBiometryIsNoBiometry`
- `infisicalGrantDoesNotLoadOrHoldTheGitHubKey`
- `infisicalGrantExpiryEndsTheMinterOnce`
- `infisicalEndAndEndAllCallEndGrantOnce`
- `infisicalEndForHostLeavesGrantEndForIdentityEndsIt`
- `infisicalEndForIdentityDeniesAPendingSheet`
- `infisicalRemovedBeforeIssueIsNotConfigured`
- `infisicalReplyExpiryIsMinOfTokenAndGrant`
- `infisicalRelayedRequestPutsHostInAuditNotTheKey`
- `catalogListsInfisicalIdentitiesWithoutSecrets`
- `statusListsInfisicalProviderAndLabel`
- `infisicalMintErrorUsesProviderCode`
- `infisicalGrantEndedFromTheMinterIsDenied`
- `tamperedInfisicalAliasIsDeniedAndUntamperedIssues`
- `infisicalIssueQueuedBehindKeyLoadRefusesARemovedIdentity`
- `infisicalSuccessInvalidatesTouchIDAuthorization`
- `infisicalTokenReplyHostStaysBlobHostWhenDisplayHostChanges`

## Kubernetes

**`KubernetesClientTests`** — TokenRequest идёт в заданные namespace и ServiceAccount; срок не меньше 600 с и не выходит за грант; после конца гранта токен не выдаётся; доверяется только CA из kubeconfig.

- `tokenRequestShapeParsesExpirationTimestamp`
- `timestampAcceptsOffsetAndRejectsJunk`
- `helperURLIgnoresEnvironmentOverride`
- `redirectIsRefused`
- `clientCertificateInstallsIdentityAndSendsNoBearer`
- `importTargetVerifierRequestsFloorLifetimeAndEndsAccess`
- `importTargetVerifierRejectsTokenExpiringNow`
- `importTargetVerifierSurfacesNotFound`
- `minterReusesWhileRemainingExceedsSkew`
- `minterSingleFlightSharesOneRequest`
- `requestedLifetimeUnderFloorDoesNotCallAPI`
- `clampedLifetimeUnderFloorDoesNotCallAPIAndServesCacheInsideGrant`
- `theShortestHighRiskGrantStillMintsAMinuteAfterItStarts`
- `minterFollowsBrokerGrantEndAfterExtension`
- `lifetimeAtTheFloorIsAcceptedOnAFreshGrant`
- `explicitLifetimeLongerThanTheCacheMintsAgain`
- `grantLimitedTokenIsReusedForALongerRequest`
- `longerRequestDoesNotJoinAShorterMint`
- `expiredFirstMintIsRejectedAndNextMintCanBeCached`
- `minterRejectsExpiryAtReceiptEvenIfClientAcceptedEarlier`
- `expiryAfterGrantEndIsNeitherCachedNorReturned`
- `endGrantDropsCacheWipesSecretAndRemovesIdentity`
- `lateMintAfterEndGrantIsNotReturned`
- `endGrantDuringInstallRemovesTheIdentity`
- `clampedGrantSendsSecondsLeftMinusSkewNotTheRequest`
- `apiMessageIsCapped`
- `duplicateAddReusesAndLastReleaseRemoves`
- `tlsPrepareThrowsWhenClientIdentityMissingAfterRetain`
- `minterInitSweepsOrphansAndKeepsALiveGrant`
- `serverTrustChallengeUsesTheKubeconfigCAAndCancelsASystemRoot`

**`KubernetesKubeconfigTests`** — Принимаются сертификат клиента или bearer-токен; exec, auth-provider, отключённая проверка TLS и нестандартный YAML отклоняются.

- `acceptsClientCertificateAndIgnoresAnotherContextsExec`
- `acceptsBearerToken`
- `acceptsCertificateAuthorityPath`
- `refusesExecAuthProviderBasicBothInsecureAndCleartext`
- `refusesIncompleteUnexpectedAndSkipFalseIsAllowed`
- `hashInsideATokenIsKeptAndACommentAfterWhitespaceIsNot`
- `refusesAnchorsAliasesTagsDuplicateNamesControlsAndAnySkip`

**`KubernetesClusterImporterTests`** — Небезопасный kubeconfig отклоняется до записи; доступ проверяется до Touch ID; замена и удаление завершают гранты.

- `execRefusedBeforeAnyWrite`
- `insecureSkipTLSRefusedBeforeAnyWrite`
- `notHTTPSRefusedBeforeAnyWrite`
- `bothMethodsRefusedBeforeAnyWrite`
- `invalidNamespaceRefusedBeforeTouchID`
- `noBiometryThrowsAndStoresNothing`
- `touchIDDeniedStoresNothing`
- `successStoresBlobAndUpsertsRecordWithoutKeyMaterial`
- `clientCertificateImportStoresBlobAndRecordDescriptionHasNoPEM`
- `chosenContextWithExecRefusedBeforeAnyWrite`
- `chosenContextWithInsecureSkipTLSRefusedBeforeAnyWrite`
- `chosenContextWithBothMethodsRefusedBeforeAnyWrite`
- `blankAliasDefaultsToContextName`
- `selectedContextOverridesCurrent`
- `unsupportedDefaultKeepsAlternateContextAvailableForVerification`
- `importOnAMacWithoutTouchIDUsesThePasswordWhenAllowed`
- `aBiometricClusterIsNeverRewrittenWithThePassword`
- `replaceKeepsIdOverwritesKeychainAndEndsGrants`
- `replaceUnknownIdRefusesBeforeStore`
- `removeDeletesRecordAndKeychainAndEndsGrants`
- `verifyFailureStoresNothingAndSkipsTouchID`
- `verifyRunsBeforeTouchIDOnSuccess`
- `replaceAlsoVerifiesTokenTarget`
- `verifySentenceMapsNotFoundAndForbidden`

**`KubernetesRootImportTests`** — По root-доступу создаются namespace, ServiceAccount и привязка роли view.

- `createPreferredAgentTargetPostsNamespaceSAAndViewRoleBinding`
- `createIgnoresAlreadyExists409ExceptClusterRoleReconcile`
- `canSubmitRequiresRootVerifyAndLabels`
- `classifyBearerIsIssuedServiceAccountNotCreatePath`
- `listNamespacesAndServiceAccountsParseItems`

**`KubernetesImportProbeStateTests`** — Запоздавший результат проверки не меняет состояние импорта для нового выбора.

- `lateVerificationSuccessCannotEnableImportForRejectedTarget`
- `lateVerificationFailureCannotEraseNewerSuccess`
- `invalidatedVerificationCannotBeRestoredByOldSuccess`
- `createInOldContextCannotKeepNewContextLoadingOrFinishItsCreate`

**`KubernetesIdentityTests`** — Ключи RSA и EC из PEM читаются; доверие привязано к импортированному CA.

- `rsaPKCS1AndPKCS8Sign`
- `rsaShorterThanGitHubFloorStillParses`
- `ellipticSEC1AndPKCS8SignAndMatchTheCA`
- `applicationTaggedUTCTimeStillParsesAsCertificate`
- `encryptedAndGarbagePEMAreRefused`
- `identityQueriesUseApplicationTagAndCertificateLabel`
- `serverTrustAnchorsOnlyToTheImportedCA`
- `longLivedLeafTrustsItsNameAndRejectsAnother`

**`KubernetesHostTests`** — Адрес кластера принимается только по HTTPS, без логина и query.

- `httpsHostPortAndPathPrefix`
- `hostWithoutPortOmitsPort`
- `ipv6ServerHostKeepsBrackets`
- `refusesNonHTTPSUserInfoAndQuery`
- `codableRoundTrip`

**`KubernetesStoreTests`** — Запись кластера читается обратно, ключи и токены не попадают в описания.

- `bearerBlobRoundTripAndDescriptionOmitsToken`
- `certificateBlobRoundTripAndDescriptionOmitsKey`
- `refusesBothMastersUnknownFieldAndBadNames`
- `clusterListResolveAndLenientDrop`
- `secretSourceRoundTripUsesBlobServer`

**`KubernetesSettingsRenderTests`** — Лист Add Source для Kubernetes рисуется в состояниях обнаружения и проверки ServiceAccount; черновик kubeconfig не показывает исходный текст.

- `rendersImportSheetFreshBannerAndReadyPickersLight`
- `listCancellationIsNotTokenRequestCancelledSentence`
- `kubeconfigDraftDisplaySnapshotExposesNoRawText`

**`BrokerTests`** — Грант отдельный на каждый кластер; изменённая запись или конец гранта во время выпуска отменяют выдачу.

- `kubernetesMintFailureMappingSurfacesKnownErrors`
- `kubernetesLoginIsPerClusterAndSecondCallSkipsSheet`
- `kubernetesResolveRefusals`
- `brokerRejectsExpiredKubernetesTokenBeforeRecordingDelivery`
- `kubernetesReplyInlineFieldsAndAuditPrefix`
- `kubernetesRelayedRequestPutsHostInAuditNotTheKey`
- `catalogListsKubernetesClustersWithoutSecrets`
- `statusListsKubernetesProviderAndAlias`
- `tamperedKubernetesBlobIsDeniedAndUntamperedIssues`
- `kubernetesGrantEndCallsEndGrantOnce`
- `kubernetesEndForClusterDeniesPendingSheet`
- `kubernetesEndForClusterEndsLiveGrantAndNextNeedsSheet`
- `kubernetesNamedClusterWithNothingImportedIsNotConfigured`
- `kubernetesMintFinishingAfterGrantEndReturnsFailureNoAudit`

**Вручную**

- На согласованном кластере выданный kubeconfig открывает ресурсы в пределах RBAC этого ServiceAccount.

## AWS и Cloudflare R2

**`R2BrokerTests`** — Грант действует для выбранного профиля на срок из настроек; изменённая запись не выдаёт ключи.

- `r2LoginIsPerProfileAndSecondCallReusesSameCredential`
- `r2MinutesSnapshotControlsExpiryNotLaterUserDefaults`
- `r2UsesExactNonMinuteSettingsSecondsForGrantExpiry`
- `r2ResolveRefusals`
- `r2CatalogStatusAndAuditVerb`
- `r2ResolvesByUidAndRefusesUnknownOrDuplicateUid`
- `r2ReplyJSONCarriesProfileAndUidAndTheViewsAreCutFromIt`
- `tamperedR2BlobIsDeniedAndUntamperedIssues`
- `r2EndForProfileEndsLiveGrantAndNextNeedsSheet`

**`R2StoreTests`** — Профиль читается обратно, ключи не попадают в описания, срок ограничен потолком политики.

- `credentialJSONRoundTrip`
- `descriptionRedactsSecretAndAccessKeyId`
- `emptyFieldsRefused`
- `recordDecodeRefusesMismatchedKeychainAccount`
- `resolveCases`
- `policyFixtureCarriesR2MinutesCeiling`
- `minutesDefaultClampAndMissingKey`
- `secretSourceRoundTrip`

**`R2CredentialProcessTests`** — credential_process получает только нужные поля; значение кешируется до конца гранта.

- `credentialProcessJSONIsParentFieldsOnly`
- `minterCachesUntilEndGrant`
- `minterFollowsBrokerGrantEndAfterExtension`

**`AwsUIDTests`** — Профиль находится по точному UID или имени; имя не может совпадать с чужим UID.

- `uidFormatAndLegacyRecordDecode`
- `lookupByUidIsExactAndAmbiguousOnDuplicate`
- `resolveByArgumentsUsesUidOrProfileOrTheSingleProfile`
- `aProfileNameMayNotEqualAnotherProfilesUidOrId`

**`AwsCredentialBlobTests`** — Старые записи без session token читаются; токен появляется в ответе, только когда задан.

- `aBlobWrittenBeforeTheSessionTokenStillDecodes`
- `sessionTokenRoundTripsAndABlankOneMeansNone`
- `credentialProcessJSONHasSessionTokenOnlyWhenSet`

**`AwsArgumentsTests`** — Задаётся ровно один из --profile или --uid; export для shell квотируется и сбрасывает чужой session token.

- `cliTakesExactlyOneOfProfileOrUid`
- `wireArgsParseAndRefuseBothSelectors`
- `exportLinesQuoteAndOmitAnAbsentSessionToken`
- `evalRoundTripsTrickyValuesThroughPOSIXSh`
- `evalWithoutSessionTokenClearsTokenFromPreviousProfile`
- `credentialProcessViewDropsProfileAndUidAndKeepsTheToken`

**`AwsImporterTests`** — Импорт и правка под Touch ID; смена ключей завершает гранты, переименование — нет.

- `importStoresTheAccessKeyIdAndTheTokenAndADerivedUid`
- `importDrawsAnotherIdWhenTheUidIsTaken`
- `importRefusesANameThatIsAnotherProfilesUid`
- `checkReturnsTheAccessKeyIdAndFillsAnOldRecord`
- `editReplacesSecretKeyIdAndTokenUnderTheSessionsTouchIdAndEndsGrants`
- `editKeepsTheSecretAndAToken_andARenameAloneKeepsGrants`
- `unchangedEditDoesNotRewriteSavedCredential`
- `editWithoutASessionAsksTouchIdAndRefusesATakenName`

**`AwsMCPToolTests`** — aws_credential возвращает значения в ответе без файла; неверные аргументы не доходят до приложения.

- `theToolDefinitionHasTheSchemaAndNoDelivery`
- `aCallMapsToTheWireAndReturnsTheReplyInlineWithNoFile`
- `aReplyWithoutATokenHasNoSessionTokenKey`
- `badArgumentsAreRefusedBeforeTheChannel`

**`R2FormModelTests`** — Форма не подставляет секрет и токен при правке и отправляет только изменённое.

- `addNeedsNameKeyIdAndSecretButNotAToken`
- `addSessionTokenIsTrimmedAndBlankIsNil`
- `editFormPrefillsNameAndKeyIdButNeverSecretOrToken`
- `untouchedEditKeepsEverything`
- `changedKeyIdIsTrimmedAndSentOnlyWhenDifferent`
- `sessionTokenEditKeepSetClear`
- `wipeTypedDropsSecretAndTokenOnly`

**`R2SettingsFormattingTests`** — Подписи строк и ошибки не содержат значений секретов.

- `subtitleShowsUidAndAccessKeyIdOrADash`
- `copiedLines`
- `checkLine`
- `addFlowStartsOnAWSForTheAWSFilter`
- `errorSentencesNameTheProblemAndNeverAValue`

## KV и переменные окружения

**`KVEnvBrokerTests`** — Значения выдаются после одобрения и все или ни одного; замена или удаление источника завершает грант; в аудите только имена.

- `aPasswordSourceIsApprovedByPasswordOnAMacWithoutTouchID`
- `highRiskAppliesToAllKeysAndReusesApprovalUntilGrantExpiry`
- `firstRequestAsksOnceAndTheSecondReusesTheGrant`
- `aMissingKeyReturnsTheNamesAndNoValue`
- `sourceNotFoundNamesTheSelectorAndAsksNobody`
- `anAmbiguousSelectorIsBadRequestAndNeverTheFirstHit`
- `replacedFieldsEndTheGrantAndAskAgain`
- `aRemovedSourceEndsItsGrant`
- `aRequestForAnotherSourceDoesNotReuseTheGrant`
- `removeEndsTheGrantAndSettingsCanEndItExplicitly`
- `theGrantLifetimeIsTheLoginTTLAndItsEndDropsTheCredential`
- `theHoldDropsItsCredentialWhenTheGrantEnds`
- `onlyTouchIDOpensASource`
- `aDeniedApprovalLoadsNothing`
- `aSourceReplacedWhileTheSheetIsOpenIsRefused`
- `aBlobThatDisagreesWithTheRecordIsRefused`
- `auditAndRecentRowsCarryNamesAndNeverAValue`
- `historyMapsKVRowsToTheirOwnOpAndTarget`

**`KVEnvArgumentsTests`** — Нужен ровно один источник и допустимые имена ключей; export для shell сохраняет значения как есть.

- `exactlyOneSelectorIsRequired`
- `keysAreOneToHundredValidDistinctNames`
- `wireParseMirrorsTheCLIRules`
- `keyNameRuleEqualsKVCredentials`
- `exitCodesForTheKVCases`
- `exportLinesFollowArgumentOrderAndQuoteEveryValue`
- `aPartialResultNeverProducesExportLines`
- `evalRoundTripsTrickyValuesThroughPOSIXSh`
- `processMapsTheReplyOntoExportsOrMissing`

**`KVEnvHandlerTests`** — Приложение принимает операцию kv_env и отвечает в ожидаемой форме.

- `theBrokerHandlerAnswersKvEnvWithTheJSONShape`
- `theProcessorDoesNotRejectKvEnvAsUnknown`

**`KVMCPToolTests`** — kv_env отдаёт значения в ответе без файла; неверные аргументы не доходят до приложения.

- `theToolDefinitionHasTheSchemaAndNoDelivery`
- `theServerListsKvEnv`
- `aCallMapsToKvEnvAndReturnsTheReplyInlineWithNoFile`
- `theUidSelectorAndAMissingReplyPassThrough`
- `aFailureFromTheChannelIsAToolError`
- `invalidArgumentsNeverReachTheChannel`

**`KVCatalogTests`** — Каталог называет источники и ключи без значений.

- `catalogListsKVNamesUidsAndKeyNamesAndNoValue`
- `catalogHasAnEmptyKVListWhenNoSourceIsImported`

**`KVSourceImporterTests`** — Импорт, замена и удаление меняют связку ключей и список согласованно; отказ ничего не пишет.

- `importSealsFieldsAndAppendsRecord`
- `validationAndNameFailuresWriteNothingAndSkipTouchID`
- `noBiometryOrCancelledWritesNothing`
- `replaceSwapsTheWholeFieldSetKeepingIdentity`
- `replaceRefusalsLeaveTheOldPairIntact`
- `renameNeedsNoTouchIDAndKeepsSecret`
- `uidCollisionAtImportDerivesAFreshId`
- `removeDeletesKeychainItemAndRecord`

**`KVEditFlowTests`** — Правка идёт под одним Touch ID; отмена сохраняет старые значения; переименование не трогает секрет.

- `beginEditLoadsValuesUnderOneLiveTouchID`
- `beginEditRefusals`
- `checkCountsKeysWithOneTouchIDAndEndsIt`
- `checkReportsADamagedItem`
- `saveWithTheSessionNeedsNoSecondTouchID`
- `expiredEndedOrForeignSessionAsksAgain`
- `aCancelledReconfirmationKeepsTheOldPair`
- `nameOnlyEditNeedsNoTouchIDAndKeepsTheSecret`
- `unchangedSaveWritesNothing`
- `fieldsUnchangedButRenamedOnlyRenames`
- `invalidInputWritesNothing`

**`KVSourceStoreTests`** — Поиск по имени и UID точный; двусмысленное совпадение не выбирает первое.

- `userDefaultsKey`
- `roundTripUpsertAndRemove`
- `undecodableAndRepeatedRecordsAreLeftOut`
- `nameCollisionIsCaseInsensitiveAndCoversUidAndId`
- `lookupByNameIsExactAndCaseSensitive`
- `lookupByUidIsExactAndCaseSensitive`
- `lookupByUidMatchingTwoRecordsIsAmbiguousNeverFirstHit`
- `storeLookupReadsUserDefaults`

**`KVSourceRecordTests`** — Запись источника строго декодируется, имена нормализуются.

- `uidFormat`
- `keychainAccountIsKVSourceUUIDLowercase`
- `keyNamesAreSortedUnique`
- `codableRoundTrip`
- `nameRules`
- `strictDecodeRefusesMismatchedAccountBadNameAndBadKeys`

**`KVCredentialTests`** — Набор ключей проверяется по именам, числу и значениям; повреждённые данные отклоняются.

- `roundTripKeepsEveryField`
- `serializeIsSortedEnvelope`
- `keyNameRule`
- `rejectsNoFieldsAndTooMany`
- `rejectsBadKeyAndDuplicate`
- `valueRules`
- `errorsCarryMessagesAndDescriptionRedactsValues`
- `deserializeRefusesMalformedBlobs`

**`KVSecretSourceTests`** — Значения сохраняются, читаются и удаляются под учётной записью источника.

- `storeLoadRemoveRoundTripUnderRecordAccount`

**`KVFormModelTests`** — Форма не отправляется без имени и строк, пробелы в значениях сохраняются.

- `startsWithOneBlankRowAndCannotSubmit`
- `pairsSkipBlankRowsTrimKeysAndKeepValues`
- `canSubmitNeedsNameAndARow`
- `addAndRemoveRows`
- `validateReportsTheFirstFailure`
- `editFormFromCredentialIsSortedAndNeverEmpty`

**`KVSettingsFormattingTests`** — Подписи, копирование и ошибки показывают имена ключей, но не значения.

- `subtitleShowsUidCountAndKeyNamesOnly`
- `copyKeysTextHasAllKeysSeparatedBySingleSpaces`
- `copiedLines`
- `keysSummaryIsTheKeyHalfOfTheSubtitle`
- `addFlowStartsOnTheKindOfTheSelectedFilter`
- `checkLine`
- `errorSentencesNameTheProblemAndNeverTheValue`

**`HighRiskSourceUITests` (UI)** — Сохранённое значение при правке скрыто, его можно показать и снова скрыть.

- `testSavedKVValueCanBeRevealedAndHiddenFromSourcesEdit`

## Резервная копия ключей

**`BackupServiceTests`** — Выгрузка читает всё под одним Touch ID; восстановление в пустое хранилище даёт те же записи и секреты; неверный ключ и изменённый файл не меняют ничего; существующее не перезаписывается; сбой посередине перечисляет восстановленное и нет; в файле нет открытых секретов и ключа восстановления; дата и контрольная сумма сохранённой выгрузки читаются из настроек.

- `checksumAndPersistence`
- `exportReadsEveryItemUnderOneTouchID`
- `aPasswordAppIsLeftOutAndDoesNotBreakTheExport`
- `aPasswordSourceOfEveryKindIsLeftOut`
- `onlyPasswordAppsIsNothingToExportAndAsksForNoTouchID`
- `restoreIntoAnEmptyMacGivesEqualSourcesThatWork`
- `fileAndAuditHoldNoSecretNameOrRecoveryKey`
- `twoExportsShareNoKeyOrSalt`
- `wrongKeyWritesNothing`
- `oneFlippedBitAnywhereIsRefused`
- `aNewerFormatIsNamed`
- `aValidCipherAroundADamagedListIsRefused`
- `existingSourcesAreSkippedAndNotOverwritten`
- `aListedSourceWithoutItsKeychainItemGetsItBack`
- `aListedSourceWhoseItemCannotBeReadIsNeverTouched`
- `aSourceWhoseItemCannotBeCheckedIsSkipped`
- `anUnlistedItemIsRelistedOnlyWhenItHoldsTheSameBytes`
- `aNameHeldByAnotherSourceIsSkipped`
- `aFailurePartWayReportsWhatWasAndWasNotRestored`
- `aLabelOverTheMemberLimitIsReported`
- `exportWithoutTouchIDThrowsAndReadsNothing`
- `restoreWithoutTouchIDWritesNothing`
- `anItemThatCannotBeReadStopsTheExport`
- `sourcesWithoutAUsableKeyAreNamedAsLeftOut`
- `nothingToExportAsksForNoTouchID`
- `theVaultNeverReplacesAnItemOnRestore`
- `theFileIsOwnerOnlyAndReadBack`

**`RecoveryKeyTests`** — Ключ восстановления читается без учёта регистра, пробелов и дефисов; опечатка отличается от чужого ключа; копия в буфере помечена скрытой и очищается.

- `textIsFourteenGroupsOfFourThatParseBack`
- `keysAreNotRepeated`
- `parsingIgnoresCaseSpacesAndDashes`
- `oneWrongCharacterIsATypoNotAnotherKey`
- `otherMistakesAreNamed`
- `copyIsMarkedConcealedAndClearedLater`
- `clearingLeavesWhatWasCopiedSince`

**`BackupUITests` (UI)** — Из настроек: выгрузка, сохранение файла, удаление источника, восстановление из файла по ключу; значение источника на месте.

- `testExportThenRestoreBringsARemovedSourceBack`

**Вручную**

- На подписанной сборке: один лист Touch ID на выгрузку и один на восстановление, файл сохраняется и открывается через системные панели, восстановленный источник выдаёт доступ.

## Группы источников

**`SourceGroupSettingsTests`** — Предел размера группы сохраняется по завершении ввода; причины недоступности совпадают с проверкой выдачи; возврат уровня риска восстанавливает выбор метки.

- `labelEligibilityNamesEachReasonTheStoreRejects`
- `memberLimitPersistsOnlyWhenAnInRangeDraftIsCommitted`
- `restoresTheLabelAfterRevertingRiskUnlessItWasClearedOrChanged`
- `validatesDistinctLabelsSizeAndRiskConsistency`
- `persistsGroupsAndClampsSettings`
- `memberLimitFloorIsTheLargestSavedGroup`
- `explicitApprovalPlanRejectsDuplicatesRiskChangesAndMixedRisk`
- `batchStagingDiscardsEverythingWhenAnyTargetFails`
- `riskChangedGroupRemainsEditableButIsNotEligible`

**`KVEnvBrokerTests`** — Одно одобрение выдаёт отдельные гранты источникам группы; ошибка одного не оставляет частичных грантов.

- `sourceGroupKVApprovalStagesEveryCredentialBeforeCreatingGrants`
- `aPasswordApprovalTakesInOnlyPasswordGroupMembers`
- `sourceGroupCombinedLimitIncludesTriggerAndFallsBackToRequestedSource`
- `concurrentRequestsForDifferentGroupMembersShareOneApproval`
- `relayedGroupCreatesOneGrantAuditPerMemberWithoutDeliveryForUnusedMember`
- `sourceGroupKVFailureCreatesNoPartialNewGrants`
- `sourceGroupKVAndR2ShareOneApprovalAndIssueSeparateGrants`
- `sourceGroupKVAndInfisicalPreserveRestrictedCredentialWithoutMinting`
- `sourceGroupInfisicalTriggerGrantsKVAndInfisicalTogether`
- `sourceGroupKVAndKubernetesStageWithoutRequestingToken`
- `sourceGroupKubernetesTriggerGrantsKVAndKubernetesTogether`
- `sourceGroupR2AndKVShareOneApprovalAndUsePerProviderTTLs`

**`HighRiskSourceUITests` (UI)** — На вкладке Labels меняется предел размера группы; участник назначается при правке метки, а сохранённая метка видна в списке.

- `testManageSheetSavesALabelWithASource`

## Подтверждение и сроки доступа

**`GrantsTTLSettingsRenderTests`** — Подписи на вкладке Grants отражают фактические границы политики и сроки по умолчанию с группировкой цифр по локали.

- `captionUsesTheCurrentClampedRequestAndAWSDurations`
- `captionsUseEffectivePolicyAndDefaultValues`

**`ApprovalWaitTests`** — Ожидание одобрения по умолчанию 180 с (выбор 60–600 с); клиент ждёт дольше самого долгого одобрения.

- `freeUserGets180Seconds`
- `subscriberChoiceIsUsed`
- `freeUsersPickDoesNotChangeTheValue`
- `clientOperationBudgetOutlastsTheLongestApproval`

**`ApprovalStartGateTests`** — Ожидание начинается только по разрешению своего запроса; отмена снимает его сразу.

- `allowThenWaitReturnsTrue`
- `waitThenAllowReturnsTrue`
- `allowForAnotherIdDoesNotRelease`
- `cancellingTheWaitingTaskReturnsFalsePromptly`
- `dropCleansOrphanAllowAndWakesWaiter`

**`BroadGrantTests`** — Широкий доступ (admin, права сверх обычных) распознаётся с причиной и тяжестью; тяжёлый требует отметки перед Allow.

- `normalNarrowRequestHasNoReasons`
- `fullNormalSetOnNamedReposIsNotElevated`
- `ownerWideRepositoriesAloneHaveNoReasons`
- `ownerWideIsListedBesideAnElevatedPermission`
- `ownerWideOfAHighRiskSourceIsAReason`
- `adminPermissionIsElevated`
- `workflowsWriteIsElevated`
- `administrationWriteIsElevated`
- `levelAboveNormalIsElevated`
- `workflowsAdminUsesAdminReasonNotElevated`
- `ownerWideFullNormalHasNoReasons`
- `emptyRequestViaEvaluatorIsNormalOnOwnerWide`
- `reasonLinesMatchStitchCopy`
- `confirmationAllowDisabledUntilChecked`
- `mildConfirmationAllowsWithoutToggle`
- `severityActionsReadOnNamedRepoIsMild`
- `severityAdministrationWriteOnNamedRepoIsSevere`
- `severityAdministrationReadIsMild`
- `severityAdminIsSevere`
- `severityOwnerWideIsSevere`
- `severityAboveTierPlusOwnerWideIsSevere`
- `emphasisedKeysCoverAdminAndElevated`

**`AuthorizationRequestPanelRenderTests`** — Рисует варианты окна одобрения, в том числе запросы на 1, 6, 12 и 60 KV-ключей при ограниченном размере окна.

- `rendersKVKeyCountsAtMinimumPanelSize`
- `rendersLoginSheetLightStates`
- `rendersLoginSheetAsksForCasesLight`
- `rendersLoginSheetEmptyPermissionsLight`
- `rendersInfisicalLoginSheetLight`
- `rendersBroadGrantSheetLightIntoTemp`
- `rendersRelayedLoginSheetLight`
- `rendersRelayedBroadGrantSheetLight`

**`GateOnlyAuthorizerTests`** — Тестовая подмена Touch ID выключена без своего флага запуска.

- `allowOnTheGateVerifies`
- `denyCancelsTheWaitAndDenies`
- `theStubIsOffWithoutItsLaunchFlag`

**`BrokerTests`** — Отказ и таймаут не выдают грант; Deny в приложении отклоняет всех, кто ждёт это одобрение.

- `denyIssuesNoGrant`
- `noAnswerTimesOutAndCancelsTheAuthorizer`
- `ownerDenyIssuesNoGrant`
- `ownerDenyCancelsTheAuthorizer`
- `ownerDenyUnknownIdIsNoOp`
- `ownerDenyAfterVerifiedDoesNotRevokeGrant`
- `ownerDenyDeniesEveryWaiterOfTheKey`
- `unavailableIsNoAuthorizer`

**`BrokerTests`** — Срок гранта берётся из настроек и ограничен политикой; живой грант продлевается большим ttl без нового одобрения, истёкший спрашивает заново.

- `aLiveLoginExtendsForALongerTTLWithoutAsking`
- `aLongerLoginTTLDoesNotConsumeAQueuedDeny`
- `grantExtensionLogNamesTheEarlierApproval`
- `anExpiredGrantAsksAgain`
- `expiredGrantsEndWithoutARequest`
- `ttlRangeFromSettings`
- `grantLifetimeIsTheSettingsClampThenThePolicyCeiling`
- `brokerUsesExactNonHourSettingsSecondsForGrantExpiry`
- `explicitSecondsExtendAnExistingGitHubGrantWithoutAnotherApproval`
- `elevationLifetimeIgnoresRequestTTL`
- `catalogTTLBoundsForUnsetSettingsAreOneFourFourWithPolicy24`
- `catalogTTLBoundsCapASettingsRangeWiderThanThePolicy`
- `catalogRereadsTTLRangeOnEachCall`
- `catalogPreservesNonHourSettingsAndPolicySeconds`

**Вручную**

- На тестовом Mac подтвердить и отклонить запрос, затем вручную завершить грант.

## Gate: приём запросов с других Mac

**`GateRelayCoordinatorTests`** — Сессия принимается только с верным доказательством; запрос relay-Mac доходит до брокера с именем этого Mac как хостом; при отвязке его гранты завершаются.

- `negotiatedKVRepliesAndLegacyFallback`
- `attachGoodProofKeepsConnection`
- `connectedRelayIDsTrackAttachAndClose`
- `attachBadProofCloses`
- `attachWrongRoleCloses`
- `relayedGithubTokenReachesBrokerWithIdentityAndHost`
- `frameHostFieldCannotChangeGrantHost`
- `relayCallBeforeAttachIsNotDispatched`
- `removeRelayEndsGrantsAndClearsSessionKeysWithoutStoppingPairing`
- `inFlightDispatchAfterRemoveDropsReplyAndEndsGrants`
- `openPairingSetsMacClientTXT`
- `openPairingRefusedAtCapacity`

**`RelayApprovalBudgetTests`** — Ожидающий запрос соблюдает дедлайн relay-вызова; после него грант не выдаётся.

- `lateVerificationCannotIssueAGrant`
- `shorterBudgetDoesNotCancelAnotherApproval`
- `expiryDuringKeyLoadDropsTheKeyAndPreventsGrantInsertion`

**`KVRelayGateTests`** — Пересланный kv_env доходит до брокера с именем relay-Mac; неверные аргументы отклоняются.

- `relayedKvEnvReachesTheBrokerWithHostAndRelayName`
- `aBrokerRefusalIsRelayedAsAnError`
- `malformedKvEnvArgsAreRefusedBeforeTheBroker`

**`AwsRelayGateTests`** — Пересланный aws_credential доходит до брокера с именем relay-Mac и пишется в журнал по профилю.

- `relayedAwsCredentialReachesTheBrokerWithHostAndRelayName`
- `bothSelectorsAreRefusedBeforeTheBroker`
- `theForwardedCallIsLoggedWithProfileOrUidAsTheSummary`

**`RemoteMacsSettingsRenderTests`** — Окно Remote Macs с кодом сопряжения: рисуется в картинку без ошибки (с эталоном она не сравнивается).

- `rendersRemoteMacsWithOneRelayAndPairingCodeLight`

**Вручную**

- Сопрячь второй Mac, выполнить через него запрос, затем отвязать его и проверить, что запрос больше не проходит.

## Relay: пересылка запросов на другой Mac

**`RelayClientCoordinatorTests`** — Клиент пересылает запрос по сессии и возвращает ответ; без найденного gate запрос завершается ошибкой, состояние — Unreachable; попытки повторяются до отвязки.

- `unreachableWhenNoGatePaired`
- `unreachableWhenBrowseMissesWithinDeadline`
- `sessionCallRoundTripWithFakeLink`
- `dropMidCallFailsInFlight`
- `unreachableDeadlineConstantIsFiveSeconds`
- `concurrentCallsCompleteWithRepliesInReverseOrder`
- `longApprovalWaitSurvivesHeartbeatsWithPongs`
- `missedPongEndsSessionAndFailsPendingCalls`
- `awaitingHelloStillTimesOutOnStall`
- `fullExchangeThroughGateCoordinator`
- `startWithStoredGateAttemptsSessionAndConnects`
- `pairingFinishedAttemptsSessionWithoutAgentCall`
- `failedAttemptSetsUnreachableThenRetriesAfterBackoff`
- `failedAttemptsDoNotNestOnResultsHandlers`
- `agentCallDuringAttemptJoinsSameSession`
- `failedAgentCallKeepsMaintainRetry`
- `unpairStopsRetries`
- `stopStopsRetries`
- `settingsTabsHideRemoteMacsInRelayMode`
- `forwardedTokenCallRecordsWaitingThenRecentServed`
- `forwardedTokenCallRecordsDeniedAndUnreachable`
- `catalogAndStatusAreNotRecordedInForwardedLog`
- `recentCallsCapKeepsNewestTwenty`
- `parseHostGrantsReadsStatusJSON`
- `refreshHostGrantsSkipsWhenNotConnectedAndDoesNotCancelRetry`
- `refreshHostGrantsSendsHostStatusWhenConnected`
- `queuedApprovalStillReceivesItsReply`
- `longestConfiguredApprovalStillReceivesItsReply`
- `legacyGateRejectsLargeCallPrecisely`
- `negotiatedSessionTimesOutOneCallAndKeepsPinging`

**`RelayRequestHandlerTests`** — В режиме Relay операции уходят на gate с личностью клиента и причиной; сроки согласуются со старыми версиями.

- `forwardingSendsIdentityAndReasonAndReturnsGateReply`
- `forwardingIncludesInfisicalToken`
- `forwardingIncludesKubernetesToken`
- `newRelayForwardsExactSecondsToNewGate`
- `newRelayConvertsExactlyRepresentableSecondsForOldGate`
- `newRelayNormalizesLegacyHourRequestForNewGate`
- `newRelayRefusesUnrepresentableSecondsForOldGate`
- `relayNormalizesLegacyCatalogBoundsToSeconds`
- `pingReportsGateReachabilityLocally`
- `gateUnreachableReturnedAsWireError`
- `modeAwareRoutesByMode`
- `relayPingReplyPassesThePingValidator`
- `pingValidatorRejectsAMalformedGate`
- `wireIdentityMapsVerifiedPeerNotRequestClient`
- `gateUnreachableCodeExists`
- `processorStillRejectsUnknownOpBeforeHandler`

**`KVRelayHandlerTests`** — Пересылка kv_env возвращает ответ или код отказа gate.

- `aPairedMacForwardsKvEnvWithPeerIdentityAndReason`
- `aGateRefusalComesBackWithItsCode`

**`AwsRelayHandlerTests`** — Пересылка aws_credential возвращает ответ gate.

- `aPairedMacForwardsAwsCredentialWithItsArgsAndGetsTheWireReply`

**`RelayMainWindowRenderTests`** — Состояния главного окна в режиме Relay: рисуется в картинку без ошибки (с эталоном она не сравнивается).

- `rendersConnectedWaitingAndBothEmptyStatesLight`

**Вручную**

- Выполнить один локальный и один relay-запрос на связке relay-Mac и gate-Mac, затем отключить gate и проверить состояние соединения.

## Смешанный режим: пересылка и свои источники

**`MixedRequestHandlerTests`** — Локально идут только запросы с именем своей записи (GitHub App, Infisical, Kubernetes, AWS/R2, KV); catalog и status объединяются и отвечают без gate; выход из режима завершает локальные гранты.

- `githubTokenNamingALocalAppIsServedHere`
- `githubTokenNotNamingALocalAppGoesToTheGate`
- `repositoriesFollowTheAppName`
- `otherSourcesIgnoreAnAppName`
- `aRecordOfThisMacIsServedHere`
- `anythingElseGoesToTheGate`
- `aRequestNamingNoRecordGoesToTheGate`
- `severalRecordsMustLiveOnOneMac`
- `relayModeSendsALocalAppNameToTheGate`
- `catalogAppendsLocalAppsToTheGateAnswer`
- `catalogWithoutTheGateHoldsOnlyTheLocalPart`
- `withNoPairedGateTheAnswerSaysSo`
- `catalogAnswersWhenTheGateStaysSilent`
- `gateDeadlineIsShorterThanTheCallerWaits`
- `catalogAppendsLocalRecordsOfEveryType`
- `statusAppendsLocalGrantsToTheGateAnswer`
- `statusWithoutTheGateHoldsTheLocalGrants`
- `localGrantsOfEveryTypeAreListedAndEndOnLeaving`
- `leavingDeniesAWaitingRequestOfAnyType`
- `onlyLeavingMixedEndsLocalGrants`
- `mixedModeIsStored`
- `leavingEndsGrantsAndDeniesWaitingRequests`

**Вручную**

- В смешанном режиме добавить GitHub App, получить по его имени токен при выключенном gate-Mac, затем переключить режим и проверить, что грант завершён.

## Сопряжение Mac и защищённый канал

**`ApprovalPairingTests`** — Код одинаков на обеих сторонах только без подмены; окно даёт 3 попытки и 120 с; до совпадения секреты не передаются.

- `testThePeerAnsweringTheInitiatorsPairingConnectionCannotTestPINsOffline`
- `testBeforeTheMatchTheInitiatorSendsOnlyPublicValues`
- `testTheRecomputabilityCheckAndTheGrindCatchAFieldThatDependsOnASecret`
- `testAFreshWindowHasThreeTriesAndA120SecondDeadline`
- `testEachChargeSpendsOneTryAndTheThirdClosesTheWindow`
- `testTheDeadlineClosesTheWindowEvenWithTriesInHand`
- `testAGrantClosesTheWindowAndItGrantsOnce`
- `testBothScreensShowTheSameCodeAndTheMacsMatchFirstEndsPaired`
- `testAConfirmThatArrivesFirstWaitsForTheMacsMatchAndBothSidesEndTerminal`
- `testEveryComparisonAttemptMintsItsOwnKeysAndNonces`
- `testARoleCopiedBeforeItsAttemptStartsHoldsNoKeyOrNonceAndEachCopyMintsItsOwn`
- `testTheCodeIsEightDigitsInTwoGroupsOfFourWithLeadingZerosKept`
- `testTheWireMatchesTheByteContractRecomputedFromTheLiteralLabels`
- `testARelayThatRunsOneAttemptWithEachSideLeavesTheTwoScreensShowingDifferentCodes`
- `testAnAdaptiveRelayFindsNoValuesThatMakeOneScreenShowTheOthersCode`
- `testTheListenerRefusesARevealThatDoesNotOpenTheCommitment`
- `testATamperedListenerKeyOrNonceBreaksTheProof`
- `testATamperedConfirmProofOrIdentityBoxEndsTheAttempt`
- `testATamperedGrantProofOrGrantBoxHandsTheInitiatorNoTrustKey`
- `testAGrantWithAShortTrustKeyOrNoMacIDIsRefused`
- `testABoxThatOpensButHoldsNoUsableJSONIsMalformedNotABadProof`
- `testEveryFrameFitsTheFrameLimitWhateverTheDevicesAreNamed`
- `testTheClientsDoesNotMatchEndsTheAttemptOnBothSides`
- `testTheMacsDoesNotMatchEndsTheAttemptEvenAfterAVerifiedConfirm`
- `testTheComparisonRolesRefuseMessagesOutOfOrder`
- `testARepeatedMatchChangesNothingAndTheAttemptStillPairs`
- `testAPeerOnThePINPairingIsToldToUpdateInItsOwnFrame`
- `testARefusalIsNeverAnsweredWhateverItsReasonOrPairingVersion`
- `testAnOlderOrNewerPeerEndsTheAttemptWithAVersionReason`
- `testTheWireMappingRefusesIncompleteFramesAndOtherKinds`
- `testLowOrderAndWrongSizedValuesEndTheAttemptOnEitherSide`
- `testEveryErrorMapsToTheReasonTheOtherSideIsTold`
- `testEveryComparisonThatReachedTheKeysCostsOneTryAndAMatchGrantsOnce`
- `testThreeFailedComparisonsCloseTheWindowAndAnOlderPeerCostsNothing`
- `testAnAttemptAbandonedAfterTheKeysCostsOneTry`
- `testARelayThatDropsEveryAttemptWhoseCodeMissesDrawsThreeCodesPerWindow`
- `testAClientMacPairsByComparisonAndIsRecordedAsAClientWithTheEcho`
- `testTheInitiatorChecksTheKindEchoInTheGrant`
- `testAnIdentityOfAnyOtherKindIsNotAdmitted`
- `testThePairingPayloadsKeepTheirWireKeys`
- `testTheAttachProofBindsTheTrustKeyChallengeApproverAndMac`

**`ApprovalTLSTests`** — Подключается только сопряжённый ключ; слушатели принимают лишь соседей по локальной сети.

- `testThePairedKeyConnectsAndTheMacReadsThePeerIDAsServerName`
- `testAnIdentityTheMacDoesNotHoldIsRefused`
- `testAKnownIdentityWithTheWrongKeyIsRefused`
- `testARemovedPeerIsRefusedByTheLiveIndexBeforeAnyRebuild`
- `testTheSessionListenerAcceptsLocalLinkPeersOnly`
- `testThePairingListenerAcceptsLocalLinkPeersOnly`
- `testOutgoingParametersAreNotLimitedToTheLocalLink`
- `testThePairingListenerStillAcceptsALoopbackConnection`

**`ApprovalFramingTests`** — Кадры канала собираются по частям; слишком большие, мусорные и чужой версии отклоняются.

- `testRoundTripPreservesBinaryFields`
- `testPingAndPongRoundTrip`
- `testFrameLengthIsBigEndianPrefix`
- `testByteAtATimeDelivery`
- `testTwoFramesInOneChunk`
- `testOversizedLengthIsRejectedBeforeBuffering`
- `testGarbageBodyIsRejected`
- `testUnsupportedVersionIsRejected`
- `testEnvelopeVersionTwoIsRequiredSinceTheAuthenticatedLink`
- `testMacMessageRoundTripsOnAPairFailureAndAnOlderMacOmitsIt`
- `testMacMessageIsSanitisedForDisplay`

**`RelayFrameTests`** — Запросы и ответы relay кодируются в пределах лимита кадра.

- `relayCallRoundTrip`
- `relayReplyRoundTripSuccessAndError`
- `oversizedRelayCallReturnsNil`
- `encodeThrowsFrameTooLarge`
- `opsAndRoleConstants`
- `maximumKVKeysFitRelay`
- `largeKVReplyFitsRelay`
- `fullAgentPayloadsFitEvenWithSlashHeavyBase64`

**`PairedGateServerStoreTests`** — Сопряжённый gate сохраняется и удаляется; режим по умолчанию — gate.

- `inMemoryRoundTripAndUnpair`
- `appModeDefaultsToGate`

**`PairedRelayStoreTests`** — Сопряжённые relay-Mac добавляются и удаляются.

- `inMemoryAddAndRemove`
- `pairedNetworkClientMapsToRelay`

## Интерфейс для агентов

**`CLIProtocolTests`** — MCP-сервер объявляет инструменты, проверяет аргументы и раскрывает presets прав; ошибки канала становятся ошибками инструмента.

- `mcpInitializeReportsServerInfo`
- `mcpInitializeAdvertisesListChanged`
- `mcpToolTextIsOneShortLineWithNoVersion`
- `mcpCatalogAndStatusMergeServerFields`
- `mcpPreservesBrokerServerAndAddsMCPFields`
- `mcpServerFieldsOmitUnknownKeys`
- `mcpResumeEmitsListChangedBeforePendingLine`
- `mcpToolsListNamesCatalogGithubTokenAndStatus`
- `mcpToolsCallCatalogUsesConnectTimeout`
- `mcpToolsCallGithubTokenUsesOperationTimeoutAndReturnsText`
- `mcpGithubTokenWithoutPermissionsIsPermissionsRequiredAndSkipsChannel`
- `mcpGithubTokenEmptyPermissionsIsPermissionsRequiredAndSkipsChannel`
- `mcpGithubTokenPresetReadRepoExpands`
- `mcpGithubTokenPresetOpenPRExpands`
- `mcpGithubTokenPresetManageIssuesExpands`
- `mcpGithubTokenExplicitPermissionsReplacePreset`
- `mcpGithubTokenPresetAlonePassesPermissionsRequired`
- `mcpGithubTokenUnknownPresetIsBadRequest`
- `mcpGithubTokenBuildsRequestWithPermissions`
- `mcpGithubTokenReposReachWireArgs`
- `mcpGithubTokenAppReachesWireArgs`
- `mcpGithubTokenMinRemainingMinutesReachesWireAndSchema`
- `mcpGithubTokenMinRemainingMinutesRejectsInvalidValues`
- `rawGithubTokenMinRemainingMinutesValidatesWireValues`
- `mcpToolsListDocumentsAppAndStatus`
- `mcpGithubTokenRepoAndReposIsBadRequest`
- `mcpGithubTokenElevenReposIsBadRequest`
- `cliGithubTokenWithoutPermissionsStillBuildsRequest`
- `mcpToolsListDocumentsPresetsOnGithubToken`
- `mcpToolsCallStatusUsesConnectTimeout`
- `mcpToolsCallChannelErrorIsToolErrorNotTransportError`
- `mcpMalformedJSONIsParseError`
- `mcpUnknownMethodIsMethodNotFound`
- `mcpNotificationIsIgnored`
- `mcpInfisicalTokenRejectsUnknownArguments`
- `mcpInfisicalTokenFileDeliveryIsSentToTheApp`
- `mcpKubernetesTokenFileDeliveryIsSentToTheApp`
- `theRequestCarriesDeliveryThroughTheWireAndTheClientTag`
- `mcpMissingReasonIsInvalidParams`

**`MCPTokenFileDeliveryTests`** — Файлы токенов доступны только владельцу и пишутся атомарно; в тексте ответа токена нет.

- `directoryIs0700AndFilesAre0600`
- `fileContentsMatchFixedFakeToken`
- `concurrentReplacementsPublishCompleteTokenFiles`
- `failedPublicationLeavesDestinationAndRemovesStagingFile`
- `replacementDoesNotFollowDestinationSymlink`
- `fileReplyHasNoTokenSubstring`
- `infisicalFileDeliveryWritesOnlyTheTokenFile`
- `kubernetesFileDeliveryWritesKubeconfigAndNoTokenInReply`
- `kubeconfigRoundTripKeepsSpecialAliasScalars`
- `purgeRemovesPastEpochFilesAndKeepsFutureOnes`
- `purgeLeavesEveryFileGate425DidNotWrite`
- `purgeDoesNotFollowASymlinkedRoot`
- `theDirectoryIsIgnoredByGitAndPurgeKeepsTheIgnoreFile`
- `anExistingIgnoreFileIsNotRewrittenAndAMissingOneIsRestored`
- `prepareLeavesNoProbeFileBehind`
- `kubectlUsagePassesAPathWithAColonAsOneFile`
- `theParentFolderIsNeverCreated`
- `usagePathsAreOneShellWordEach`
- `unwritableDirectoryYieldsDeliveryFailedWithoutTokenInMessage`
- `wrongDirectoryModeYieldsDeliveryFailed`
- `symlinkAtTokenRootIsRefusedAndWritesNothing`
- `mcpFileDeliveryIsAskedOfTheAppAndItsPathsPassThrough`
- `mcpFileDeliveryRefusesAReplyThatStillHoldsAToken`
- `aReplyWithPathsAndATokenIsStillRefused`
- `mcpInlineAndAbsentDeliveryMatchTodaysReply`
- `mcpToolsListKeepsTheFileDeliveryCommands`
- `mcpUnknownDeliveryIsBadRequestToolError`

**`MCPToolsViewTests`** — Список инструментов в Settings строится из определений MCP-сервера, команды регистрации ведут к установленному приложению.

- `displayRowsMatchDefinitionsCountAndNames`
- `displayRowsCarryParameterTypesAndRequiredFlags`
- `versionDisplayFormat`
- `registerCommandIsUserScopeAtInstalledApp`
- `clientPresetsMatchStitchSnippets`
- `installedBinaryReadyReflectsExecutableAtPath`
- `mcpToolsMenuUsesSettingsTabTag`

**`MCPResumeTests`** — Сервер перезапускает себя только после замены бинарника, сохраняет состояние сессии и запускает копию, наследующую песочницу, которая лежит в собранном приложении.

- `payloadRoundTrips`
- `payloadRoundTripsWithNilClientName`
- `garbagePayloadDecodesToNil`
- `oversizedClientNameIsCapped`
- `decideReexecsOnlyWhenDevInoDifferAndFileExists`
- `resumeImageSitsBesideTheRunningExecutable`
- `theBuiltAppCarriesTheResumeImage`
- `theSignedResumeImageInheritsTheSandboxAndKeepsTheToolIdentifier`

**`AgentChannelSocketTests`** — Сокет и каталог закрыты от других пользователей; непроверенная сторона отвергается; второй сервер не стартует.

- `pingRoundTripsOverTheSocket`
- `severalSequentialCallsEachGetAnAnswer`
- `noSocketMeansAppNotRunning`
- `stoppedServerMeansAppNotRunning`
- `clientRefusesAnUnverifiedServerBeforeSendingAnything`
- `serverAnswersAnUnverifiedClientWithUnverifiedPeerOnly`
- `directoryIs0700AndSocketIs0600`
- `aLooseDirectoryModeIsTightened`
- `aSymlinkedDirectoryIsRefused`
- `secondServerOnTheSameDirectoryRefusesToStart`
- `aStaleSocketIsReplaced`
- `aLiveListenerWithoutTheLockIsNotStolen`
- `aNonSocketFileAtTheSocketPathIsLeftAlone`
- `pathOverTheLimitIsSocketPathTooLong`
- `addressAcceptsExactly103BytesAndRejects104`
- `oversizedRequestIsRejectedWithoutReachingTheHandler`
- `frameSplitAcrossWritesIsReassembled`
- `silentClientIsDisconnectedAtTheDeadline`
- `readTimesOutWhenNothingArrives`
- `aBlockedHandlerDoesNotBlockOtherConnections`
- `connectionsOverTheCapAreClosed`

**`AgentChannelFramingTests`** — Кадры локального канала ограничены по размеру; обрезанные и неизвестные запросы отклоняются.

- `headerIsFourBytesBigEndian`
- `encodePrefixesThePayload`
- `payloadLengthReadsBigEndian`
- `payloadLengthAcceptsExactlyTheCapAndRejectsOneMore`
- `payloadLengthRejectsTheLargestPossiblePrefix`
- `zeroLengthFrameIsRejectedBothWays`
- `encodeRefusesAPayloadOverTheCap`
- `capsMatchThePlan`
- `readFrameReturnsThePayload`
- `readFrameReadsTwoFramesBackToBack`
- `closeAtAFrameBoundaryIsAnOrderlyEnd`
- `shortHeaderIsATruncatedFrame`
- `shortPayloadIsATruncatedFrame`
- `oversizedFrameIsRejectedAfterReadingOnlyTheHeader`
- `writeFrameWritesHeaderAndPayload`
- `requestCarriesTheProtocolVersion`
- `responsesCarryTheProtocolVersion`
- `failureWireShape`
- `jsonValueRoundTripKeepsBooleansAndNumbersApart`
- `requestCarryingADbFieldIsDecodedLikeAnUnknownField`
- `unknownOpIsRejected`
- `knownOpsAreExactlyTheCases`
- `pingResultIsTheVersionObject`
- `everyErrorCodeStringRoundTripsAndMapsToItsExit`
- `userFacingMessagesDoNotMentionDatabases`
- `requirementsPinTheTeamAndTheIdentifier`

**`AgentChannelProcessorTests`** — Неверный запрос получает понятную ошибку; таймаут операции длиннее ожидания одобрения.

- `pingIsAnsweredWithPingResultAndTheSameID`
- `unknownOpIsABadRequestFromTheProcessor`
- `anotherProtocolVersionIsABadRequest`
- `garbageIsABadRequestWithoutAnID`
- `aMalformedRequestStillEchoesItsID`
- `oversizedResponseBecomesAnInternalError`
- `dataOpTimeoutOutlastsTheApprovalWait`
- `pingUsesTheConnectTimeoutUnlessTheClientIsShorter`
- `appNotRunningNamesGate425`
- `clientPingSucceedsOnPingResult`
- `clientPingRejectsAnythingButPingResult`
- `clientSurfacesTheAppsErrorCode`
- `clientSurfacesTransportErrorsAsTheirCode`
- `validationRejectsAMismatchedID`
- `validationRejectsAnotherProtocolVersion`
- `validationRejectsInconsistentSuccessAndFailure`
- `theHostDoesNotServeUnderTests`

## Брокер, гранты и политика

**`BrokerTests`** — Login на владельца общий для AI-агентов и переиспользуется; повышение прав одобряется отдельно; конец последнего гранта сбрасывает ключ и кеш.

- `productMappingTable`
- `everyKnownAgentCLIHasAProduct`
- `grantKeyIsSubjectAndTier`
- `grantKeyGainsAppWhenNamed`
- `grantKeySameLocalAndAnyRelayHost`
- `sameSubjectDifferentRelayIDsShareOneKey`
- `grantKeyGitHubStringsStayByteIdentical`
- `endGrantsForHostLeavesSharedLogin`
- `relayedAuthorizationRequestCarriesRelayHostName`
- `grantSummaryCarriesIssuingHostAndInfisicalHost`
- `twoNormalsSameOwnerOneAuthorization`
- `normalForSecondOwnerNeedsSecondAuthorization`
- `liveLoginThenElevationAndUnion`
- `claudeAndGrokShareOneLogin`
- `unattributedReusesAILogin`
- `missAuthorizesThenHitServesWithoutAsking`
- `denyingElevationLeavesTheLoginGrant`
- `anApprovedWiderElevationUnionsScopeAndMintsOnlyTheRequest`
- `aDeniedWiderElevationLeavesTheElevationGrant`
- `ownerDenyOfAWiderElevationLeavesTheElevationGrant`
- `aWiderElevationThatTimesOutLeavesTheElevationGrant`
- `aWiderConcurrentElevationAuthorizesOnlyAfterTheInFlightOne`
- `grantScopeCoversASubsetAndUnionsTheRest`
- `theAuthorizationRequestCarriesTheRequestScope`
- `aKeyThatWillNotLoadIssuesNoGrant`
- `concurrentRequestsForOneKeyShareOneAuthorization`
- `anyOwnerIsAllowedAndCodexSharesAILogin`
- `notConfiguredAsksNobody`
- `upstreamErrorsCarryStatusAndMessage`
- `endingTheLastGrantDropsTheKeyAndClearsTheCache`
- `endAllDropsTheKeyAndClearsEveryCache`
- `theModelMirrorsGrantsAndEnds`
- `catalogJSONHasNoKeyMaterial`
- `statusOverTheChannelListsSharedAIGrants`
- `statusCarriesNewFieldsAndNeverAToken`
- `argumentValidation`
- `leavingMixedModeEndsAnApprovedGrantStillLoadingItsKey`
- `leavingMixedModeEndsLiveGrantsBeforeWaitingForALoad`
- `aRequestFromBeforeLeavingMixedModeAsksForNothingAfterIt`
- `aWiderRequestBehindADeniedOneOpensNoSheetAfterLeavingMixedMode`
- `grantEndedDuringRecordServingAppStaysEnded`

**`AgentClientIdentificationTests`** — Клиент определяется по цепочке процессов; разные приложения-хосты получают разные ключи клиента, неопознанный процесс — свой.

- `aPlainExecutableIsKeyedByItsPathAndNamedByArgv0`
- `aNativeAgentCLIIsKeyedAsAnAgentAndNamedByTheProduct`
- `aClaudeOrchestratorsGrokWorkerSharesClaudesKey`
- `aToolRunThroughUvUnderClaudeIsClaude`
- `npmClaudeCodeUnderCursorsTerminalIsClaudeNotCursor`
- `aPythonScriptInCursorsTerminalWithNoAgentCLIIsCursor`
- `twoGrokVersionsAreOneKeyAndKeepTheirRealPaths`
- `plainUvInTerminalIsKeyedAsTheExecutableAsBefore`
- `aBundledHelperUnderClaudeIsClaudeNotTheApp`
- `grokTypedInATerminalIsGrokOnEveryTab`
- `programNameAndKnownAgentMatching`
- `theRealInspectorWalksAMultiLevelChainPastShToTheTestHost`
- `everyProcessInsideOneAppBundleIsThatApp`
- `twoDifferentHostsNeverShareAKey`
- `anInterpreterIsKeyedByScriptAndByItsOwnInstance`
- `aTerminalIsOneClientPerTab`
- `anOrphanedCLIIsOnlyItself`
- `aParentThatStartedAfterItsChildIsAReusedPid`
- `anUnreadableParentOrPathIsUnattributed`
- `aChainOfOnlyShellsBeyondTheDepthCapIsUnattributed`
- `unattributedIdentitiesOfDifferentProcessesDiffer`
- `interpreterNamesAndScriptArguments`
- `theDarwinInspectorReadsThisProcess`
- `aVersionDirectoryAndACellarVersionAreOneClient`
- `claudeInCursorsTerminalIsNotCursor`
- `systemPathToolsBetweenAnAppAndTheCLIAreSkipped`
- `sshAskpassOfTwoHostsAreTwoKeys`
- `aToolAndAGitSubcommandAreSkippedUpToTheHost`
- `pythonInsideAnAppIsAnInterpreterAndWalksToTheHost`
- `aPythonBesideAnApprovedPythonDoesNotShareTheGrant`
- `aCursorAgentUnderClaudeKeysToClaudeAndOneFromATerminalIsOneStableAgentKey`
- `aPythonScriptUnderATerminalCursorAgentKeysToThatAgent`
- `tmuxAndScreenPanesAreTabs`
- `anInterpreterBelowTheDepthCapOrAnUnreadableLinkIsThatInterpreter`
- `identifyingVerifierFillsClientFromTheInspector`

**`PolicyTests`** — Повреждённая политика запрещает всё; права сверх обычного набора считаются повышением; сроки ограничены потолком.

- `malformedJSONDeniesAll`
- `emptyDataDeniesAll`
- `overflowingLegacyDurationFailsClosed`
- `namedRepoWithNormalPermissionsIsNormal`
- `secondsPolicyPreservesArbitraryNormalAndElevationDurations`
- `anyOwnerIsAllowed`
- `absentPermissionsUseNormalSet`
- `ownerWideWithinNormalIsANormalLogin`
- `ownerWideOfAHighRiskSourceStaysElevated`
- `permissionAboveNormalIsElevated`
- `permissionOutsideNormalIsElevated`
- `multipleReposPassThrough`
- `loginTTLDefaultsAndClampsToCeiling`
- `elevationIgnoresRequestedTTL`
- `permissionLevelOrdering`

## Хранение ключей и переименование

**`VaultTests`** — Принимается только RSA-ключ от 2048 бит; копии в памяти затираются; App JWT подписывается; неудачная ротация оставляет прежний ключ.

- `pkcs1PEMParsesToItsDER`
- `pkcs8PEMUnwrapsToTheSamePKCS1DER`
- `crlfAndSurroundingWhitespaceAreAccepted`
- `encryptedPEMIsRejected`
- `ecAndOtherKeyTypesAreRejected`
- `malformedOrTruncatedDERIsRejected`
- `badArmourOrBase64IsRejected`
- `rsaKeyBelow2048BitsIsRejected`
- `appJWTHasExactHeaderAndClaimsAndVerifiesWithThePublicKey`
- `base64URLUsesTheURLAlphabetWithoutPadding`
- `consumingZeroesTheSourceDataAndWipeZeroesTheBuffer`
- `vaultKeyStillSignsAfterItsInputBufferIsWiped`
- `importStoresPKCS1DERZeroesThePEMAndSavesConfig`
- `importWithoutBiometryIsRefusedAndStoresNothing`
- `importRefusesBadConfigOrKeyBeforeTouchingTheStore`
- `failedRotationKeepsReadableKeyAndOriginalRecord`
- `failedRemovalOfOldKeyRollsBackRotation`
- `failedReadBackDeletesTheStoredItemAndSavesNoConfig`
- `appJWTNeedsConfigAndALoadedKey`
- `vaultIsTheGitHubProvidersJWTSource`
- `loadWithConfigButNoStoredKeyIsNotConfigured`
- `vaultErrorsMapToWireCodes`
- `keychainStatusesMapToVaultErrors`
- `keychainQueryAddressesTheDataProtectionItem`
- `accessGroupMatchesOnlyTeamPrefixedGate425`
- `keychainStoreWithoutTheEntitlementRefusesEveryCall`
- `configAcceptsDigitsAppIDAndAnOptionalPrintableAlias`

**`SourceStorageTests`** — Сбой добавления, правки или удаления не теряет прежнюю запись; удаление можно повторить.

- `failedAddDoesNotDeleteExistingItem`
- `duplicateWithoutLiveAuthorizationRefusesUpdate`
- `failedKVEditPreservesCredentialProtectionAndRecord`
- `removalCanBeRetried`

**`CredentialRenameTests`** — Переименование Infisical и Kubernetes идёт под Touch ID, занятые имена отклоняются.

- `infisicalRenameUpdatesBlobAndRecord`
- `infisicalRenameWithEmptyAliasClearsIt`
- `infisicalSameAliasIsNoOpWithoutTouchID`
- `infisicalCollisionIsRefusedBeforeTouchID`
- `infisicalClearingAliasOntoAnotherUnaliasedHostIsRefused`
- `infisicalRenameKeepsCaseOnlyChangeOfOwnAlias`
- `infisicalInvalidAliasIsRefusedBeforeTouchID`
- `infisicalUnknownIdentityIsNotConfigured`
- `infisicalTouchIDDeniedChangesNothing`
- `infisicalNoBiometryChangesNothing`
- `infisicalRecordStaysWhenBlobWriteFails`
- `infisicalBlobReadFailureLeavesRecordUntouched`
- `brokerAliasCheckPassesAfterInfisicalRename`
- `kubernetesRenameUpdatesBlobAndRecord`
- `kubernetesSameAliasIsNoOpWithoutTouchID`
- `kubernetesEmptyAliasIsRefusedBeforeTouchID`
- `kubernetesCollisionIsRefusedBeforeTouchID`
- `kubernetesTouchIDDeniedChangesNothing`
- `kubernetesRecordStaysWhenBlobWriteFails`
- `kubernetesUnknownClusterIsNotConfigured`
- `brokerAliasCheckPassesAfterKubernetesRename`

## Токены в файлах (delivery=file)

**`TokenFileDeliveryHandlerTests`** — Без папки отказ до брокера; с папкой файлы пишутся приложением, в ответе только пути; в relay файлы пишет Mac агента.

- `noFolderIsRefusedBeforeTheBroker`
- `anUnusableFolderIsRefusedBeforeTheBroker`
- `aFolderThatNoLongerTakesFilesIsRefusedBeforeTheBroker`
- `aDeletedFolderIsRefusedAndNotRecreated`
- `githubFilesGoIntoTheSubfolderAndTheReplyHasNoToken`
- `infisicalAndKubernetesWriteTheirOneFile`
- `inlineAndRefusalsPassThroughUntouched`
- `otherOpsAndValuesAreBadRequests`
- `relayModeWritesHereAndForwardsNoDelivery`

**`TokenFolderStoreTests`** — Выбранная папка сохраняется, при смене из старой удаляются только файлы Gate425, просроченные файлы чистятся при запуске.

- `nothingChosenAndAChosenFolder`
- `aStaleBookmarkIsRewritten`
- `aFolderInTheTrashIsUnavailable`
- `aTrashedFolderIsStillPurgedAndEmptiedOnChange`
- `changingTheFolderRemovesOnlyOurFilesFromTheOldOne`
- `thePurgeLoopPurgesAtStart`
- `theSystemBookmarkRoundTrips`

**`TokenFolderPromptTests`** — Окно первого запуска открывается только без выбранной папки и один раз за установку: любое закрытие, включая выход из приложения, запоминается.

- `showsOnlyWithoutAFolderAndOnlyOnce`
- `aChosenFolderOpensNoWindow`
- `closingTheWindowEndsItForTheInstallation`
- `quittingWithTheWindowOpenCountsAsClosed`
- `rendersInLightAndDark`

**`TokenFolderPromptUITests` (UI)** — Окно первого запуска открывает выбор папки и закрывается по Later; без отдельного аргумента тестовый запуск его не показывает.

- `testFirstLaunchWindowOpensThePickerAndCanBePostponed`
- `testChoosingAFolderClosesTheFirstLaunchWindow`
- `testStubLaunchShowsNoFirstLaunchWindow`

**`EntitlementsTests`** — Ни в одном entitlements-файле нет temporary-exception.

- `noEntitlementsFileCarriesATemporaryException`
- `theAppMayWriteAChosenFolderAndKeepIt`
- `theToolClaimsOnlyTheSandboxAndTheAppGroup`
- `theResumeImageOnlyInheritsTheSandbox`

**Вручную**

- В подписанной сборке выбрать папку, перезапустить приложение, получить токен с delivery=file и прочитать его из агента командами из usage.

## Источники и главное окно

**`SourcesSearchTests`** — Поиск работает вместе с фильтром вида источника; имена и UID копируются без подписей, несколько имён KV-ключей можно скопировать через пробел.

- `offersCopyAllOnlyForMultipleKVKeys`
- `matchesSourceMetadataWithinTheSelectedProvider`
- `matchesProviderHostShownInTheSourceList`

**`GrantsWindowRenderTests`** — Аватар соответствует ID выдавшего грант GitHub App; главное окно рисуется в картинку.

- `rendersStatusStripAndIdleReadyLightAndDark`
- `rendersGateMainWindowWithRelaysAndWithoutLight`

**`GrantDetailViewRenderTests`** — Карточка гранта: рисуется в картинку без ошибки (с эталоном она не сравнивается).

- `rendersLightAndDarkWithReasonAndChain`

**`GrantsModelAttentionTests`** — Внимание привлекается один раз на каждый новый запрос.

- `attentionFiresOncePerNewIdNotOnRepeatOrRemoval`
- `allowMarksVerifyingAndApplyPrunesGateAndVerifying`

## Источники высокого риска

**`HighRiskSourceTests`** — На всех путях одобрение с предупреждением переиспользуется до конца гранта; отметка переживает добавление и правку.

- `githubReusesApprovalUntilGrantExpiry`
- `githubAutomaticSelectionReusesApprovalForMarkedCandidate`
- `repositoriesReusesAnApprovedHighRiskGrantWithoutPrompting`
- `infisicalReusesApprovalEvenRelayed`
- `kubernetesReusesApproval`
- `awsReusesApproval`
- `concurrentRequestsShareOneCoveringApproval`
- `otherSourcesKeepReusingTheirGrant`
- `marksStoredUnderTheOriginalKeyAreHonoured`
- `theFlagRoundTripsThroughAddAndEdit`
- `theCautionNamesTheSourceOnEveryPath`
- `anApprovedHighRiskGrantRemainsVisibleUntilExpiry`
- `anOrdinarySourceKeepsItsGrantAfterTheRequest`

**`HighRiskDurationTests`** — Грант высокого риска живёт свой срок, не дольше обычного и не продлевается без нового одобрения.

- `theSettingStaysBetweenItsMinimumAndThePolicyCeiling`
- `githubUsesItsOwnDurationAndAsksAgainAfterIt`
- `aCallersTTLIsClampedAsForAnUnmarkedSource`
- `aLiveHighRiskGitHubGrantIsNeverExtended`
- `aSourceMarkedWhileAnExpiredGrantDrainsGetsNoUnmarkedGrant`
- `aHighRiskElevationTakesTheShorterDuration`
- `aHighRiskOwnerWideRequestStaysElevated`
- `infisicalUsesItsOwnDurationAndIsNeverExtended`
- `kubernetesAndAWSUseTheHighRiskDuration`
- `aHighRiskAWSGrantTakesTheShorterOfTheWindowAndTheDuration`
- `markingNeverLengthensAGrantPastTheOrdinaryOne`
- `anOrdinarySourceKeepsTheOrdinaryRange`
- `settingsCapTheOrdinaryMaximumAtThePolicyCeiling`
- `kvUsesTheHighRiskDuration`
- `aHighRiskGroupNeverLengthensAMember`

**`HighRiskApprovalTests`** — Изменение отметки завершает прежний грант; новое одобрение получает предупреждение и дальше переиспользуется.

- `markingAppEndsLoginAndUsesNormalLoginApproval`
- `highRiskInfisicalRequestShowsNoticeAndReusesApproval`
- `highRiskAWSProfileTakesTheHighRiskDurationWhenItsWindowIsLonger`
- `markingKubernetesEndsItsGrantAndRequiresFreshApproval`

**`KVHighRiskTests`** — KV-источник высокого риска одобряется один раз, в том числе через relay.

- `aHighRiskSourceReusesApprovalEvenRelayed`

**`KVHighRiskStubAuthorizerTests`** — Deny в окне отклоняет запрос и показывает предупреждение; Allow оставляет переиспользуемый грант.

- `denyFromThePanelRefusesTheRequestAndShowsTheCaution`
- `allowFromThePanelServesTheSecretAndLeavesAReusableHighRiskGrant`

**`HighRiskRenderTests`** — Настройки, предупреждение и окно одобрения рисуются; текст называет срок гранта.

- `rendersTheSettingsPiecesAndTheCaution`
- `rendersApprovalPanelsForAHighRiskRequest`
- `theApprovalTextShowsTheOrdinaryGrantLifetime`

**`HighRiskSourceUITests` (UI)** — Строка High-risk secret есть во всех окнах добавления; значок появляется и снимается через Edit; окно одобрения показывает предупреждение и срок.

- `testLabelsGroupGrantsAndMemberLimit`
- `testEveryProviderAddSheetHasTheHighRiskRow`
- `testKVSourceImportedHighRiskShowsBadgeAndEditClearsIt`
- `testApprovalPanelShowsTheCautionForAHighRiskRequest`

## История запросов

**`HistoryStoreTests`** — Записи сохраняются и удаляются по сроку хранения; старые файлы базы мигрируют; сбой базы не ломает выдачу.

- `rowsOfAnUnknownProviderStayInTheFileAndAreNotReturned`
- `insertThenReadBack`
- `infisicalLocationsRoundTripForServesAndRefusals`
- `purgeRemovesExpiredAndKeepsFresh`
- `reopenKeepsRowsAndSchemaVersion`
- `hostRoundTrips`
- `migratesRealV1FileAddsHostColumn`
- `migratesRealV2FileAddsProviderColumn`
- `migratesV3FileWithRowidPrimaryKey`
- `migratesRealV3FileAddsOutcomeAndNullableGrantID`
- `closedOrBrokenStoreDoesNotThrowIntoCaller`

**`HistoryRefusalAndMappingTests`** — Каждая выдача и отказ дают ровно одну строку.

- `deniedBrokerCallWritesOneHistoryRowWithoutGrantID`
- `servedCallWritesExactlyOneHistoryRow`
- `mapperServedHowForEachCase`

**`RecentRequestDetailTests`** — Недавний запрос хранит, как он обслужен, scope, причину и клиента.

- `recentRequestDetailRecordsServedHowAndScopeFields`

**`BrokerTests`** — Аудит хранит отпечаток токена, но не токен; список недавних запросов ограничен 20.

- `recentRequestsRingKeepsTwentyNewestWithHostAndTarget`
- `theAuditRecordHasTheFingerprintAndNeverTheToken`

## Оболочка приложения

**`SettingsScreensUITests` (UI)** — Вкладки и листы настроек, копирование и метки проверяются через интерфейс; снимки сохраняются в двух темах.

- `testEverySettingsScreenInLightAndDark`
- `testTypeSwitchClearsDraftAndEditHasNoTypeSelector`
- `testCreateLabelDuringKVImport`
- `testCopiesSourceNameUIDAndKey`

**`UIFormattingTests`** — Сроки, scope, коды сопряжения и тексты ошибок форматируются по заданным образцам.

- `authorizationSummaryUsesCanonicalSecondsForEveryProvider`
- `grantsPaginationUsesFilteredPageBounds`
- `remainingTimeTextFormatsSecondsAndExpired`
- `vaultErrorSentenceMapsKnownVaultErrors`
- `keyMetadataLineUsesUnknownForMissingValues`
- `githubAppsStatusLineNamesOneAppOrCountsSeveral`
- `countdownSecondsTextShowsWholeSecondsOrExpired`
- `expiresClockTextUsesLocalHourMinute`
- `approvalExpiresPromptAndAutoDenyCopy`
- `awsApprovalAndTouchIDLabelsUseTheSameEffectiveMinutes`
- `grantDetailFormatting`
- `ttlHoursPillAndFooterAndFilterLines`
- `grantsMacFilterMatchesAllThisMacRelayAndRemovedHost`
- `approvalTargetScopeTextKeepsOwnerForAllRepositories`
- `atRestModeLabelAndImportSuccessLine`
- `formatPairingCodeSpacesEightDigits`
- `relayedFromAndRemoteMacPairedDateLines`
- `scopeTextJoinsRepositoriesAndPermissions`
- `menuAndSettingsCaptionHelpersMatchStitchWording`
- `kvRequestedKeysLineDistinguishesAnEmptyRequest`
- `sealedKeyLabelsMatchStitchWording`
- `relayGitHubRequestSummaryFormatsReposAndOwnerWide`
- `relayInfisicalRequestSummaryUsesIdentityOrDefault`
- `relayKubernetesRequestSummaryUsesClusterOrDefault`
- `relayClientAndCallerClassLabels`
- `relayStripTitleNamesMixedMode`
- `passwordApprovalAppliesOnlyWithoutTouchIDAndWithAPasswordApp`

**`TitleBarDoubleClickTests`** — Системная настройка двойного клика переводится в свернуть, увеличить или ничего.

- `mapsMinimizeToMinimize`
- `mapsNoneToNone`
- `mapsMaximizeAndOtherToZoom`
- `mapsAbsentToZoom`

**`TitleBarDoubleClickUITests` (UI)** — Двойной клик по заголовку следует системной настройке; кнопки окна остаются доступны.

- `testDoubleClickOnTitleChromeFollowsAppleActionOnDoubleClick`
- `testDoubleClickOnTopStripFollowsAppleActionOnDoubleClick`
- `testTrafficLightButtonsStillWork`

**`MenuBarSettingsRenderTests`** — Изображения панелей настроек в светлой и тёмной темах содержат видимые элементы.

- `rendersSettingsPanesLightAndDark`

**`AboutSettingsTests`** — Вкладка About открывается по сохранённому значению; ссылка ведёт на https://github.com/venus-8/gate425; изображения панели в светлой и тёмной темах содержат видимые элементы.

- `aboutTabResolves`
- `linksThePublicRepository`
- `rendersAboutPaneLightAndDark`

**`ShowInDockSettingTests`** — Show in Dock по умолчанию выключен и сохраняется.

- `defaultsToOffAndMapsToAccessory`
- `roundTripPersists`

**`VersionLineTests`** — Строка версии собирается из номера, сборки и ревизии.

- `versionLineFormatsMarketingBuildAndRevision`
- `versionLineServerFieldsOmitMissingKeys`
- `bundleLocationFollowsASymlinkIntoTheAppLayout`

**`VersionClipboardTests`** — Копирование версии пишет точную строку в буфер обмена.

- `copyWritesExactStringToTheGivenPasteboardOnly`
