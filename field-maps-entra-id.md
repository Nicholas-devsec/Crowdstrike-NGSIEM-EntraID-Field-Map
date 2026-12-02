# Field Maps: Microsoft Entra ID

This file is the schema authority for confirmed Microsoft Entra ID fields in repo `3pi_microsoft_entra_id`.

Use these field maps before generating queries. If a field is not listed below, do not assume it exists.

For Falcon EDR sensor telemetry, use [field-maps.md](field-maps.md) instead. This file covers only the Entra ID (Azure AD) third-party ingest.

## How To Use This File

1. Start every query with `#repo=3pi_microsoft_entra_id`.
2. Narrow by `Vendor.category` or `Vendor.operationName` before adding field filters.
3. Check for confirmed fields below before referencing any field.
4. Prefer the normalized ECS-style fields (`user.name`, `source.ip`, `event.action`) for cross-source correlation.
5. Prefer the raw `Vendor.properties.*` fields when you need Entra-specific detail that normalization drops.
6. Only use joins when the join keys are confirmed here or in the user's prompt.
7. To work with detections rather than raw telemetry, start from the base search in [NG SIEM Detections](#ng-siem-detections) instead of filtering a repo directly.
8. When a request names a relative time window and asks for the filtering to be in the query, look up the current date and time first, then follow [Relative Time Ranges Filtered Directly In Query](#relative-time-ranges-filtered-directly-in-query).

## Common Cross-Event Anchors

These fields appear broadly across Entra ID records and are usually safe starting pivots when present:

- `@timestamp`
- `#repo`
- `#event.dataset`
- `Vendor.category`
- `Vendor.operationName`
- `Vendor.resultType`
- `Vendor.tenantId`
- `Vendor.correlationId`
- `user.name`
- `user.email`
- `user.id`
- `source.ip`
- `event.action`
- `event.outcome` (as `#event.outcome`)
- `Vendor.properties.userPrincipalName`
- `Vendor.properties.appDisplayName`
- `Vendor.properties.correlationId`

## Repo And Log Coverage

- Repo: `3pi_microsoft_entra_id`
- Records are Azure Monitor diagnostic envelopes: a common `Vendor.*` envelope plus a category-specific `Vendor.properties.*` payload.
- Category is carried in `Vendor.category` and `Vendor.properties.category`; the specific activity is in `Vendor.operationName` and `Vendor.properties.activityDisplayName`.
- Sign-in-shaped payloads (`Vendor.properties.authenticationDetails*`, `appliedConditionalAccessPolicies*`, `deviceDetail.*`, `riskLevel*`) and audit-shaped payloads (`Vendor.properties.targetResources[*]`, `initiatedBy.*`, `additionalDetails[*]`) both appear in this repo.
- Array fields are flattened with explicit indices. Only the indices listed below are confirmed present; do not invent higher indices.

Use the curated sections below for the safest fields and pivots.

## Platform And Ingest Metadata

### Repo And Parser Metadata

- Source: Packaged field inventory
- Confirmed fields:
  `#repo`, `#repo.cid`, `#Vendor`, `#type`, `#event.dataset`, `#event.module`, `#event.kind`, `#event.outcome`, `#ecs.version`, `#Cps.version`, `@sourcetype`, `@source`, `@id`, `@rawstring`, `@dataConnectionID`, `Parser.version`, `Ngsiem.enrichments.fields[0]`, `Ngsiem.enrichments.fields[1]`
- Confirmed useful pivots:
  `#repo`, `#event.dataset`, `#event.outcome`, `#type`
- Notes:
  `@rawstring` holds the unparsed record and is the fallback when a needed subfield is not extracted.
  `#event.outcome` is the normalized success/failure signal; `Vendor.resultType` is the Entra-native equivalent.

### Timestamps

- Source: Packaged field inventory
- Confirmed fields:
  `@timestamp`, `@timestamp.nanos`, `@ingesttimestamp`, `@timezone`, `Vendor.time`, `Vendor.properties.createdDateTime`, `Vendor.properties.activityDateTime`, `Vendor.properties.timeGenerated`, `Vendor.properties.tokenIssuedAt`, `Vendor.properties.authenticationDetails[0].authenticationStepDateTime`, `Vendor.properties.authenticationDetails[1].authenticationStepDateTime`, `Vendor.properties.__UDI_RequiredFields_EventTime`
- Notes:
  `@timestamp` is the query-time field. `Vendor.time` and `Vendor.properties.createdDateTime` are the vendor-asserted event times and can differ from ingest.

## Azure Monitor Envelope

### Vendor Envelope

- Source: Packaged field inventory
- Common filter candidates:
  `Vendor.category`, `Vendor.operationName`, `Vendor.resultType`, `Vendor.tenantId`, `Vendor.identity`, `Vendor.callerIpAddress`
- Confirmed fields:
  `Vendor.time`, `Vendor.category`, `Vendor.operationName`, `Vendor.operationVersion`, `Vendor.resultType`, `Vendor.resultSignature`, `Vendor.resultDescription`, `Vendor.durationMs`, `Vendor.identity`, `Vendor.level`, `Vendor.location`, `Vendor.tenantId`, `Vendor.correlationId`, `Vendor.callerIpAddress`, `Vendor.resourceId`
- Confirmed useful pivots:
  `Vendor.correlationId`, `Vendor.tenantId`, `Vendor.callerIpAddress`, `Vendor.operationName`
- Confirmed join candidates:
  `Vendor.correlationId` to `Vendor.properties.correlationId` on related records
  `Vendor.callerIpAddress` to `source.ip`
- Notes:
  This envelope is present on every record regardless of category, so it is the safest place to start a filter.

## Normalized ECS-Style Fields

### Event Classification

- Source: Packaged field inventory
- Confirmed fields:
  `event.action`, `event.provider`, `event.reason`, `event.category[0]`, `event.category[1]`, `event.type[0]`, `event.type[1]`, `error.code`, `error.message`
- Confirmed useful pivots:
  `event.action`, `event.provider`, `event.category[0]`, `error.code`
- Notes:
  `event.action` normalizes `Vendor.operationName`. `error.code` normalizes `Vendor.properties.status.errorCode`.

### Identity

- Source: Packaged field inventory
- Confirmed fields:
  `user.name`, `user.email`, `user.id`, `user.domain`, `user.full_name`, `user.risk.static_level`, `user.target.name`, `user.target[0].name`, `user.target[1].name`, `source.user.name`, `source.user.email`, `source.user.id`, `source.Id`, `source.domain`, `destination.user.name`, `destination.user[0].name`
- Confirmed useful pivots:
  `user.name`, `user.email`, `user.id`, `user.target[0].name`
- Confirmed join candidates:
  `user.name` to `Vendor.properties.userPrincipalName`
  `user.id` to `Vendor.properties.userId`
  `user.target[0].name` to `Vendor.properties.targetResources[0].userPrincipalName`
- Notes:
  On audit records, `user.name` is the actor and `user.target*.name` is the object of the action. On sign-in records, the actor and subject are the same principal.

### Network And Geo

- Source: Packaged field inventory
- Confirmed fields:
  `source.ip`, `source.address`, `source.domain`, `source.geo.city_name`, `source.geo.region_name`, `source.geo.country_name`, `source.geo.country_iso_code`, `source.geo.location.lat`, `source.geo.location.lon`, `destination.ip`, `destination.address`, `network.type`
- Confirmed useful pivots:
  `source.ip`, `source.geo.country_iso_code`, `source.geo.city_name`
- Confirmed join candidates:
  `source.ip` to `Vendor.properties.ipAddress` and `Vendor.callerIpAddress`
- Notes:
  Geo fields duplicate `Vendor.properties.location.*`. Prefer the ECS geo fields for cross-source correlation.

### Host, Device, And User Agent

- Source: Packaged field inventory
- Confirmed fields:
  `host.id`, `host.os.name`, `host.os.full`, `host.os.type`, `host.os.version`, `user_agent.original`
- Confirmed useful pivots:
  `host.id`, `host.os.name`, `user_agent.original`
- Confirmed join candidates:
  `host.id` to `Vendor.properties.deviceDetail.deviceId`
  `user_agent.original` to `Vendor.properties.userAgent`

### HTTP

- Source: Packaged field inventory
- Confirmed fields:
  `http.request.method`, `http.response.status_code`, `http.response.bytes`
- Confirmed join candidates:
  `http.request.method` to `Vendor.properties.requestMethod`
  `http.response.status_code` to `Vendor.properties.responseStatusCode`
  `http.response.bytes` to `Vendor.properties.responseSizeBytes`

### Cloud

- Source: Packaged field inventory
- Confirmed fields:
  `cloud.provider`, `cloud.service.name`, `cloud.account.id`, `cloud.target.account.id`, `cloud.target.Resource.id[0]`, `cloud.target.Resource.id[1]`, `cloud.target.Resource.type[0]`, `cloud.target.Resource.type[1]`, `cloud.origin.Resource.id[0]`
- Confirmed useful pivots:
  `cloud.account.id`, `cloud.target.account.id`, `cloud.target.Resource.id[0]`
- Confirmed join candidates:
  `cloud.account.id` to `Vendor.tenantId` and `Vendor.properties.tenantId`
  `cloud.target.Resource.id[0]` to `Vendor.properties.targetResources[0].id`

## Sign-In Payload Fields

### Sign-In Identity

- Source: Packaged field inventory
- Common filter candidates:
  `Vendor.properties.userPrincipalName`, `Vendor.properties.userDisplayName`, `Vendor.properties.userId`, `Vendor.properties.userType`
- Confirmed fields:
  `Vendor.properties.userPrincipalName`, `Vendor.properties.userDisplayName`, `Vendor.properties.userId`, `Vendor.properties.userType`, `Vendor.properties.UserPrincipalObjectID`, `Vendor.properties.signInIdentifier`, `Vendor.properties.signInIdentifierType`, `Vendor.properties.alternateSignInName`, `Vendor.properties.identityProvider`, `Vendor.properties.homeTenantId`, `Vendor.properties.homeTenantName`, `Vendor.properties.resourceTenantId`, `Vendor.properties.tenantId`, `Vendor.properties.crossTenantAccessType`, `Vendor.properties.C_Sid`, `Vendor.properties.C_Idtyp`, `Vendor.properties.C_Iat`
- Confirmed useful pivots:
  `Vendor.properties.userPrincipalName`, `Vendor.properties.userId`, `Vendor.properties.UserPrincipalObjectID`, `Vendor.properties.homeTenantId`
- Confirmed join candidates:
  `Vendor.properties.userPrincipalName` to `user.name` and to audit `initiatedBy.user.userPrincipalName`
  `Vendor.properties.userId` to `Vendor.properties.initiatedBy.user.id`
- Notes:
  `Vendor.properties.homeTenantId` differing from `Vendor.properties.resourceTenantId` indicates guest or cross-tenant access; pair with `Vendor.properties.crossTenantAccessType`.

### Application And Resource

- Source: Packaged field inventory
- Common filter candidates:
  `Vendor.properties.appDisplayName`, `Vendor.properties.appId`, `Vendor.properties.resourceDisplayName`, `Vendor.properties.servicePrincipalName`
- Confirmed fields:
  `Vendor.properties.appId`, `Vendor.properties.appDisplayName`, `Vendor.properties.appOwnerTenantId`, `Vendor.properties.resourceId`, `Vendor.properties.resourceDisplayName`, `Vendor.properties.resourceServicePrincipalId`, `Vendor.properties.resourceOwnerTenantId`, `Vendor.properties.servicePrincipalId`, `Vendor.properties.servicePrincipalName`, `Vendor.properties.servicePrincipalCredentialKeyId`, `Vendor.properties.servicePrincipalCredentialThumbprint`, `Vendor.properties.clientCredentialType`, `Vendor.properties.clientAuthMethod`, `Vendor.properties.federatedCredentialId`, `Vendor.properties.scopes`, `Vendor.properties.roles`, `Vendor.properties.wids`
- Confirmed useful pivots:
  `Vendor.properties.appId`, `Vendor.properties.appDisplayName`, `Vendor.properties.servicePrincipalId`, `Vendor.properties.servicePrincipalCredentialKeyId`
- Confirmed join candidates:
  `Vendor.properties.servicePrincipalId` to `Vendor.properties.initiatedBy.app.servicePrincipalId`
  `Vendor.properties.appId` to `Vendor.properties.initiatedBy.app.appId`
- Notes:
  `servicePrincipalCredentialKeyId` and `servicePrincipalCredentialThumbprint` are the key fields for added-credential and app-abuse hunts.
  `wids` and `roles` carry directory role and role-template identifiers observed on the token.

### Token And Protocol

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.authenticationProtocol`, `Vendor.properties.incomingTokenType`, `Vendor.properties.tokenIssuerType`, `Vendor.properties.tokenIssuedAt`, `Vendor.properties.uniqueTokenIdentifier`, `Vendor.properties.signInTokenProtectionStatus`, `Vendor.properties.tokenProtectionStatusDetails.signInSessionStatus`, `Vendor.properties.tokenProtectionStatusDetails.signInSessionStatusCode`, `Vendor.properties.originalTransferMethod`, `Vendor.properties.isReplay`, `Vendor.properties.sessionId`
- Confirmed useful pivots:
  `Vendor.properties.uniqueTokenIdentifier`, `Vendor.properties.sessionId`, `Vendor.properties.incomingTokenType`
- Notes:
  `isReplay`, `signInTokenProtectionStatus`, and `originalTransferMethod` are the primary indicators for token-theft and token-replay hunts.
  `uniqueTokenIdentifier` and `sessionId` are strong pivots for tracing a single stolen token across records.

### Authentication Detail

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.authenticationRequirement`, `Vendor.properties.authenticationRequirementPolicies[0].detail`, `Vendor.properties.authenticationRequirementPolicies[0].requirementProvider`, `Vendor.properties.authenticationRequirementPolicies[1].detail`, `Vendor.properties.authenticationRequirementPolicies[1].requirementProvider`, `Vendor.properties.authenticationDetails[0].authenticationMethod`, `Vendor.properties.authenticationDetails[0].authenticationMethodDetail`, `Vendor.properties.authenticationDetails[0].authenticationStepDateTime`, `Vendor.properties.authenticationDetails[0].authenticationStepResultDetail`, `Vendor.properties.authenticationDetails[0].succeeded`, `Vendor.properties.authenticationDetails[0].RequestSequence`, `Vendor.properties.authenticationDetails[0].StatusSequence`, `Vendor.properties.authenticationDetails[1].authenticationMethod`, `Vendor.properties.authenticationDetails[1].authenticationMethodDetail`, `Vendor.properties.authenticationDetails[1].authenticationStepDateTime`, `Vendor.properties.authenticationDetails[1].authenticationStepResultDetail`, `Vendor.properties.authenticationDetails[1].succeeded`, `Vendor.properties.mfaDetail.authMethod`, `Vendor.properties.mfaDetail.authDetail`, `Vendor.properties.authenticationProcessingDetails[0].key`, `Vendor.properties.authenticationProcessingDetails[0].value`, `Vendor.properties.authenticationProcessingDetails[1].key`, `Vendor.properties.authenticationProcessingDetails[1].value`, `Vendor.properties.authenticationProcessingDetails[2].key`, `Vendor.properties.authenticationProcessingDetails[2].value`, `Vendor.properties.authenticationProcessingDetails[3].key`, `Vendor.properties.authenticationProcessingDetails[3].value`, `Vendor.properties.authenticationProcessingDetails[4].key`, `Vendor.properties.authenticationProcessingDetails[4].value`, `Vendor.properties.authenticationProcessingDetails[5].key`, `Vendor.properties.authenticationProcessingDetails[5].value`, `Vendor.properties.authenticationProcessingDetails[6].key`, `Vendor.properties.authenticationProcessingDetails[6].value`, `Vendor.properties.authenticationProcessingDetails[7].key`, `Vendor.properties.authenticationProcessingDetails[7].value`
- Confirmed useful pivots:
  `Vendor.properties.authenticationRequirement`, `Vendor.properties.authenticationDetails[0].authenticationMethod`, `Vendor.properties.mfaDetail.authMethod`
- Notes:
  Only `authenticationDetails[0]` and `[1]` are confirmed; do not query higher step indices.
  `authenticationProcessingDetails` is a key/value array confirmed at indices `[0]` through `[7]`; match on the `.key` field and read the matching `.value`.

### Sign-In Context

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.isInteractive`, `Vendor.properties.signInEventTypes[0]`, `Vendor.properties.clientAppUsed`, `Vendor.properties.signInActivityId`, `Vendor.properties.isTenantRestricted`, `Vendor.properties.isThroughGlobalSecureAccess`, `Vendor.properties.loggedByService`, `Vendor.properties.autonomousSystemNumber`
- Confirmed useful pivots:
  `Vendor.properties.isInteractive`, `Vendor.properties.clientAppUsed`, `Vendor.properties.signInEventTypes[0]`, `Vendor.properties.autonomousSystemNumber`
- Notes:
  `isInteractive` plus `signInEventTypes[0]` distinguishes interactive, non-interactive, service-principal, and managed-identity sign-ins in this combined repo.
  `clientAppUsed` values such as legacy protocol clients are the standard legacy-auth hunt filter.

### Device Detail

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.deviceDetail.deviceId`, `Vendor.properties.deviceDetail.displayName`, `Vendor.properties.deviceDetail.operatingSystem`, `Vendor.properties.deviceDetail.browser`, `Vendor.properties.deviceDetail.isManaged`, `Vendor.properties.deviceDetail.isCompliant`, `Vendor.properties.deviceDetail.trustType`, `Vendor.properties.C_DeviceId`, `Vendor.properties.userAgent`
- Confirmed useful pivots:
  `Vendor.properties.deviceDetail.deviceId`, `Vendor.properties.deviceDetail.displayName`, `Vendor.properties.deviceDetail.trustType`, `Vendor.properties.userAgent`
- Confirmed join candidates:
  `Vendor.properties.deviceDetail.deviceId` to `host.id`
  `Vendor.properties.deviceDetail.displayName` to Falcon `ComputerName` where hostnames align
- Notes:
  `isManaged`, `isCompliant`, and `trustType` are the device-posture triad for unmanaged-device access hunts.

### Location

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.ipAddress`, `Vendor.properties.location`, `Vendor.properties.location.city`, `Vendor.properties.location.state`, `Vendor.properties.location.countryOrRegion`, `Vendor.properties.location.geoCoordinates.latitude`, `Vendor.properties.location.geoCoordinates.longitude`
- Confirmed useful pivots:
  `Vendor.properties.ipAddress`, `Vendor.properties.location.countryOrRegion`, `Vendor.properties.location.city`
- Confirmed join candidates:
  `Vendor.properties.ipAddress` to `source.ip` and `Vendor.callerIpAddress`
- Notes:
  Pair with `source.geo.*` for impossible-travel and geo-anomaly hunts.

### Conditional Access

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.conditionalAccessStatus`, `Vendor.properties.appliedConditionalAccessPolicies[0].id`, `Vendor.properties.appliedConditionalAccessPolicies[0].displayName`, `Vendor.properties.appliedConditionalAccessPolicies[0].result`, `Vendor.properties.appliedConditionalAccessPolicies[0].conditionsSatisfied`, `Vendor.properties.appliedConditionalAccessPolicies[0].conditionsNotSatisfied`, `Vendor.properties.appliedConditionalAccessPolicies[0].enforcedGrantControls[0]`, `Vendor.properties.policyEvaluated`, `Vendor.properties.sessionLifetimePolicies[0].detail`, `Vendor.properties.sessionLifetimePolicies[0].expirationRequirement`, `Vendor.properties.conditionalAccessAudiences[0]` through `Vendor.properties.conditionalAccessAudiences[31]`
- Confirmed useful pivots:
  `Vendor.properties.conditionalAccessStatus`, `Vendor.properties.appliedConditionalAccessPolicies[0].displayName`, `Vendor.properties.appliedConditionalAccessPolicies[0].result`
- Notes:
  Only `appliedConditionalAccessPolicies[0]` is confirmed as a flattened index. Additional applied policies exist in `@rawstring` on multi-policy records; parse from `@rawstring` rather than assuming index `[1]`.
  `conditionalAccessAudiences` is confirmed contiguous from `[0]` to `[31]`.
  `conditionalAccessStatus` of not-applied combined with a privileged app is a common gap hunt.

### Risk

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.riskLevelDuringSignIn`, `Vendor.properties.riskLevelAggregated`, `Vendor.properties.riskState`, `Vendor.properties.riskDetail`, `Vendor.properties.flaggedForReview`, `user.risk.static_level`
- Confirmed useful pivots:
  `Vendor.properties.riskLevelDuringSignIn`, `Vendor.properties.riskState`, `Vendor.properties.riskDetail`
- Notes:
  `riskState` distinguishes active risk from dismissed or remediated risk; filter on it before alerting on `riskLevel*`.

### Result And Status

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.status.errorCode`, `Vendor.properties.status.failureReason`, `Vendor.properties.status.additionalDetails`, `Vendor.properties.resultReason`, `Vendor.properties.result`, `Vendor.resultType`, `Vendor.resultSignature`, `Vendor.resultDescription`, `error.code`, `error.message`, `event.reason`
- Confirmed useful pivots:
  `Vendor.properties.status.errorCode`, `Vendor.properties.status.failureReason`, `Vendor.properties.result`
- Notes:
  `Vendor.properties.status.errorCode` of zero is success on sign-in payloads; non-zero codes are the standard failure-reason grouping key for password-spray and brute-force hunts.

## Audit Payload Fields

### Audit Activity

- Source: Packaged field inventory
- Common filter candidates:
  `Vendor.properties.activityDisplayName`, `Vendor.properties.category`, `Vendor.properties.operationType`, `Vendor.properties.result`, `Vendor.properties.loggedByService`
- Confirmed fields:
  `Vendor.properties.activityDisplayName`, `Vendor.properties.activityDateTime`, `Vendor.properties.category`, `Vendor.properties.operationType`, `Vendor.properties.result`, `Vendor.properties.resultReason`, `Vendor.properties.loggedByService`, `Vendor.properties.id`, `Vendor.properties.correlationId`
- Confirmed useful pivots:
  `Vendor.properties.activityDisplayName`, `Vendor.properties.operationType`, `Vendor.properties.correlationId`
- Confirmed join candidates:
  `Vendor.properties.correlationId` to `Vendor.correlationId` and to sign-in records sharing the same correlation
- Notes:
  `activityDisplayName` is the audit equivalent of `Vendor.operationName` and is the primary audit filter.

### Initiated By

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.initiatedBy.user.id`, `Vendor.properties.initiatedBy.user.userPrincipalName`, `Vendor.properties.initiatedBy.user.displayName`, `Vendor.properties.initiatedBy.user.ipAddress`, `Vendor.properties.initiatedBy.user.userType`, `Vendor.properties.initiatedBy.user.agentType`, `Vendor.properties.initiatedBy.app.appId`, `Vendor.properties.initiatedBy.app.displayName`, `Vendor.properties.initiatedBy.app.servicePrincipalId`, `Vendor.properties.initiatedBy.app.agentType`
- Confirmed useful pivots:
  `Vendor.properties.initiatedBy.user.userPrincipalName`, `Vendor.properties.initiatedBy.user.id`, `Vendor.properties.initiatedBy.user.ipAddress`, `Vendor.properties.initiatedBy.app.servicePrincipalId`
- Confirmed join candidates:
  `Vendor.properties.initiatedBy.user.userPrincipalName` to sign-in `Vendor.properties.userPrincipalName`
  `Vendor.properties.initiatedBy.user.ipAddress` to `source.ip`
  `Vendor.properties.initiatedBy.app.appId` to sign-in `Vendor.properties.appId`
- Notes:
  Exactly one of the `user` or `app` branch is populated per record. App-initiated audits are the signal for service-principal-driven directory change.

### Target Resources

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.targetResources[0].id`, `Vendor.properties.targetResources[0].displayName`, `Vendor.properties.targetResources[0].type`, `Vendor.properties.targetResources[0].userPrincipalName`, `Vendor.properties.targetResources[0].agentType`, `Vendor.properties.targetResources[1].id`, `Vendor.properties.targetResources[1].type`, `Vendor.properties.targetResources[1].userPrincipalName`, `Vendor.properties.targetResources[1].agentType`
- Confirmed useful pivots:
  `Vendor.properties.targetResources[0].userPrincipalName`, `Vendor.properties.targetResources[0].id`, `Vendor.properties.targetResources[0].type`
- Confirmed join candidates:
  `Vendor.properties.targetResources[0].id` to `cloud.target.Resource.id[0]`
  `Vendor.properties.targetResources[0].userPrincipalName` to `user.target[0].name`
- Notes:
  Only indices `[0]` and `[1]` are confirmed. `targetResources[1]` does not carry a confirmed `displayName` or `modifiedProperties` in this dump.

### Modified Properties

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.targetResources[0].modifiedProperties[0]` through `[14]`, each with `.displayName`, `.oldValue`, and `.newValue`, except as noted below
- Confirmed index coverage:
  `.displayName` confirmed at `[0]` through `[14]`
  `.oldValue` confirmed at `[0]` through `[12]`
  `.newValue` confirmed at `[0]` through `[14]`
- Confirmed useful pivots:
  `Vendor.properties.targetResources[0].modifiedProperties[0].displayName`, and the matching `.oldValue` / `.newValue` at the same index
- Notes:
  These are only confirmed under `targetResources[0]`.
  `.oldValue` at indices `[13]` and `[14]` is not confirmed in this dump; do not assume it exists.
  Always read `.displayName` at the same index as the value you are reporting, since index position varies per record. To find a named property regardless of position, match across all confirmed indices or parse `@rawstring`.
  Role-assignment, credential-add, and policy-change hunts all resolve through this array.

### Additional Details

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.additionalDetails[0].key`, `Vendor.properties.additionalDetails[0].value`, `Vendor.properties.additionalDetails[1].key`, `Vendor.properties.additionalDetails[1].value`, `Vendor.properties.additionalDetails[2].key`, `Vendor.properties.additionalDetails[2].value`, `Vendor.properties.additionalDetails[3].key`, `Vendor.properties.additionalDetails[3].value`, `Vendor.properties.additionalDetails[4].key`, `Vendor.properties.additionalDetails[4].value`, `Vendor.properties.additionalDetails[5].key`, `Vendor.properties.additionalDetails[5].value`
- Notes:
  Key/value array confirmed at indices `[0]` through `[5]`. Match on `.key` and read the `.value` at the same index.

### Agent Attribution

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.agent.agentType`, `Vendor.properties.agent.agentSubjectType`, `Vendor.properties.initiatedBy.user.agentType`, `Vendor.properties.initiatedBy.app.agentType`, `Vendor.properties.targetResources[0].agentType`, `Vendor.properties.targetResources[1].agentType`
- Notes:
  These fields identify agentic or automated identities acting in the directory. Present but sparse; treat absence as unknown, not as human-initiated.

## Request And Correlation Fields

### Request Identifiers

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.correlationId`, `Vendor.properties.requestId`, `Vendor.properties.originalRequestId`, `Vendor.properties.clientRequestId`, `Vendor.properties.operationId`, `Vendor.properties.signInActivityId`, `Vendor.properties.sessionId`, `Vendor.properties.id`
- Confirmed useful pivots:
  `Vendor.properties.correlationId`, `Vendor.properties.requestId`, `Vendor.properties.sessionId`
- Confirmed join candidates:
  `Vendor.properties.correlationId` to `Vendor.correlationId`
  `Vendor.properties.originalRequestId` to `Vendor.properties.requestId` on chained records
- Notes:
  `correlationId` is the strongest key for stitching a full authentication chain across sign-in and audit records.

### Request And Response Detail

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.requestUri`, `Vendor.properties.requestMethod`, `Vendor.properties.apiVersion`, `Vendor.properties.responseStatusCode`, `Vendor.properties.responseSizeBytes`, `Vendor.properties.processingTimeInMilliseconds`, `Vendor.properties.durationMs`
- Confirmed useful pivots:
  `Vendor.properties.requestUri`, `Vendor.properties.responseStatusCode`
- Notes:
  Present on Graph-activity-shaped records. `Vendor.properties.durationMs` and `Vendor.durationMs` are separate fields; check both.

### Internal Ingest Fields

- Source: Packaged field inventory
- Confirmed fields:
  `Vendor.properties.__UDI_RequiredFields_TenantId`, `Vendor.properties.__UDI_RequiredFields_RegionScope`, `Vendor.properties.__UDI_RequiredFields_UniqueId`, `Vendor.properties.__UDI_RequiredFields_EventTime`
- Notes:
  Microsoft-internal ingest plumbing. Safe for deduplication on `__UDI_RequiredFields_UniqueId`, but do not use as analytic content.

## NG SIEM Detections

Detections are queried through a packaged base search rather than by filtering a repo directly. This is the entry point for showing every NG SIEM detection in a CID, including the correlation-rule detections that create tickets.

### Detections Base Search

- Source: Confirmed operational use
- Function:
  ```
  $falcon/ngsiem-content:ngsiem_detections_base_search(Vendor=*,scope=all)
  ```
- Parameters:
  `scope` reduces the amount of data the query retrieves
  `all` — all data is in scope
  `cs` — only CrowdStrike detections are in scope
  `3p` — only third party or correlation rule detections are in scope
  `Vendor` looks for alerts from a single vendor and should match the value of the `#Vendor` field in the logs
- Example usage:
  ```
  $falcon/ngsiem-content:ngsiem_detections_base_search(Vendor=*,scope=all)           // All detections
  $falcon/ngsiem-content:ngsiem_detections_base_search(Vendor=crowdstrike,scope=cs)  // Only CrowdStrike detections
  ```
- Notes:
  Set `scope` as narrowly as the hunt allows. `scope=all` is the widest and most expensive option.
  `scope=3p` is the right scope when the target is correlation-rule detections rather than native CrowdStrike detections.
  `Vendor=*` matches every vendor; pass a specific value matching `#Vendor` to isolate one source.

### Detection Fields

These are the fields the detections base search exposes. Fields of the underlying raw record are not available downstream of the base search unless the base search surfaces them, so treat this list as the full working schema for detection queries.

- Source: Confirmed operational use
- Confirmed fields:
  `Vendor`, `_count`, `detection_type`, `event.severity`, `first_seen`, `last_seen`, `Ngsiem.alert.id`, `Ngsiem.event.data_domain`, `report_name`, `severity`, `source.ip`, `user.name`
- Confirmed useful pivots:
  `detection_type`, `report_name`, `Vendor`, `user.name`, `source.ip`, `Ngsiem.alert.id`
- Confirmed join candidates:
  `user.name` to `Vendor.properties.userPrincipalName` and `user.email` on Entra records
  `source.ip` to `Vendor.properties.ipAddress` and `Vendor.callerIpAddress` on Entra records
- Notes:
  `detection_type` identifies what produced the detection. A value of `NGSIEM Correlation Rule` means the record matched a correlation rule, and a correlation-rule match is what delivers a ticket. Filter, correlate, and case against this field to scope a hunt to ticket-generating detections.
  `report_name` carries the detection rule name, so it is the field to group or pivot on when you need to know which specific rule fired.
  `Vendor` is the vendor of the originating log and is the value the base search's `Vendor` parameter matches against.
  `Ngsiem.alert.id` is the unique alert identifier and is the key for tracing a single detection or deduplicating results.
  `Ngsiem.event.data_domain` identifies the data domain the detection came from and is useful for separating identity detections from endpoint or network detections.
  `first_seen` and `last_seen` bound the detection window on an aggregated detection; `_count` is the number of underlying events rolled into it.
  `severity` and `event.severity` are both present. Confirm which one the target rule set populates before filtering, rather than assuming they agree.
  `user.name` and `source.ip` are the only entity fields exposed here, so they are the pivots back into the Entra repo for full context on a detection.
- Example:
  ```
  $falcon/ngsiem-content:ngsiem_detections_base_search(Vendor=*,scope=3p)
  | detection_type="NGSIEM Correlation Rule"
  | groupBy([report_name], function=count(as=DetectionCount), limit=max)
  | sort(DetectionCount, order=desc)
  ```

## Query Patterns

### Relative Time Ranges Filtered Directly In Query

When a request is phrased relatively — "over the last 7 days", "in the past 24 hours", "since 3 hours ago" — and asks for the time filtering to live in the query rather than the UI time picker, resolve the range to literal epoch milliseconds before writing the query.

Procedure:

1. Look up the current date and time. Do not estimate it and do not reuse a timestamp from an earlier query.
2. Convert the current time to epoch milliseconds.
3. Subtract the requested window to get the lower bound, in milliseconds:
   hours: `hours * 3600000`
   days: `days * 86400000`
4. Filter on the literal value with `| @timestamp >= <epoch_ms>`. Add `| @timestamp <= <epoch_ms>` for a closed range.
5. Ask which timezone the output should display in, or use the one the requester named. Pacific and Eastern are the usual choices.
6. Convert every timestamp in the output with `formatTime()` so no raw epoch value reaches the rendered table.

Worked example. At `2026-08-30 20:07:39 PDT` the current epoch is `1788145659000`, so the last 7 days starts at `1788145659000 - (7 * 86400000)` = `1787540859000`:

```
#repo=3pi_microsoft_entra_id
| @timestamp >= 1787540859000
| Vendor.properties.isInteractive=true
| Vendor.properties.status.errorCode=0
| groupBy(
    [user.email, source.ip],
    function=[
      count(as=SignInCount),
      min(@timestamp, as=FirstSeen),
      max(@timestamp, as=LastSeen)
    ],
    limit=max
  )
| FirstSeen_Pacific := formatTime(
    "%Y-%m-%d %H:%M:%S",
    field=FirstSeen,
    timezone="America/Los_Angeles"
  )
| LastSeen_Pacific := formatTime(
    "%Y-%m-%d %H:%M:%S",
    field=LastSeen,
    timezone="America/Los_Angeles"
  )
| table([user.email, source.ip, SignInCount, FirstSeen_Pacific, LastSeen_Pacific], limit=1000)
| sort(SignInCount, order=desc)
```

Common window offsets, in milliseconds:

| Window | Offset to subtract |
| --- | --- |
| 1 hour | `3600000` |
| 6 hours | `21600000` |
| 12 hours | `43200000` |
| 24 hours | `86400000` |
| 7 days | `604800000` |
| 14 days | `1209600000` |
| 30 days | `2592000000` |
| 90 days | `7776000000` |

Timezone values for output formatting:

| Requested | `timezone=` value |
| --- | --- |
| PST / PDT / Pacific | `America/Los_Angeles` |
| EST / EDT / Eastern | `America/New_York` |
| CST / CDT / Central | `America/Chicago` |
| MST / MDT / Mountain | `America/Denver` |
| UTC | `UTC` |

Notes:

- Epoch bounds are absolute. A query written today with a hardcoded bound covers a fixed window, not a rolling one, and will silently drift as it ages. Recompute the bound whenever the query is rerun, or state the window it was built for.
- Use the IANA zone names rather than the abbreviations. `America/Los_Angeles` resolves to PST or PDT automatically for the date being formatted; a fixed offset does not and will be wrong across a DST boundary.
- Epoch values here are milliseconds, not seconds. A seconds-precision value is off by a factor of 1000 and will match either everything or nothing.
- Format after aggregating, never before. `formatTime()` produces a string, and `min()` / `max()` on a string do not order chronologically.

### Converting Epoch Timestamps To Formatted PST And EST

Entra timestamps are epoch milliseconds. Aggregations such as `min()` and `max()` return raw epoch values, so format them with `formatTime()` before display. The pattern below groups interactive successful sign-ins by source IP and renders first and last seen in both Pacific and Eastern time.

```
#repo=3pi_microsoft_entra_id
| @timestamp >= 1787443200000
| user.email="johh.doe@example.com"
| Vendor.properties.isInteractive=true
| Vendor.properties.status.errorCode=0
| source.ip=*
| groupBy(
    [source.ip],
    function=[
      count(as=SignInCount),
      min(@timestamp, as=FirstSeen),
      max(@timestamp, as=LastSeen)
    ],
    limit=max
  )
| FirstSeen_Pacific := formatTime(
    "%Y-%m-%d %H:%M:%S",
    field=FirstSeen,
    timezone="America/Los_Angeles"
  )
| LastSeen_Pacific := formatTime(
    "%Y-%m-%d %H:%M:%S",
    field=LastSeen,
    timezone="America/Los_Angeles"
  )
| FirstSeen_Eastern := formatTime(
    "%Y-%m-%d %H:%M:%S",
    field=FirstSeen,
    timezone="America/New_York"
  )
| LastSeen_Eastern := formatTime(
    "%Y-%m-%d %H:%M:%S",
    field=LastSeen,
    timezone="America/New_York"
  )
| table([
    source.ip,
    SignInCount,
    FirstSeen_Pacific,
    LastSeen_Pacific,
    FirstSeen_Eastern,
    LastSeen_Eastern
  ], limit=1000)
| sort(SignInCount, order=desc)
```

Pattern notes:

- `@timestamp >= <epoch_ms>` is a literal epoch-millisecond bound and is independent of the UI time picker.
- `formatTime()` takes the epoch field via `field=` and an IANA zone via `timezone=`; `America/Los_Angeles` and `America/New_York` handle daylight saving automatically, so they are correct year-round rather than fixed PST/EST offsets.
- Format the aggregate outputs after `groupBy()`, not before. Formatting first turns the values into strings and breaks `min()` and `max()`.
- `Vendor.properties.isInteractive=true` with `Vendor.properties.status.errorCode=0` scopes the result to successful interactive sign-ins only.
- `source.ip=*` requires the field to be present, dropping records where it was not extracted.
- `sort()` after `table()` orders the rendered rows; `limit=max` on `groupBy()` avoids truncating the group set before aggregation.

## Cross-Source Join Notes

- `Vendor.properties.userPrincipalName` and `user.name` map to Falcon `UserName` or `UserPrincipal` where the naming convention matches; validate the domain-qualification format before joining.
- `source.ip` and `Vendor.properties.ipAddress` map to Falcon `RemoteAddressIP4` on `UserLogon` and `UserLogonFailed2` for hybrid sign-in correlation.
- `Vendor.properties.deviceDetail.displayName` maps to Falcon `ComputerName` when Entra device names and sensor hostnames align.
- `Vendor.properties.deviceDetail.deviceId` is the Entra device object ID, not the Falcon `aid`. There is no confirmed direct key between them; correlate through hostname or user.

## Environment Notes

- Field names are case-sensitive as listed. Several fields mix casing conventions from the source parser, such as `source.Id`, `Vendor.properties.UserPrincipalObjectID`, and `Vendor.properties.authenticationDetails[0].RequestSequence`; preserve exact spelling.
- Both a flattened parent and its children can appear for the same object, as with `Vendor.properties.location` alongside `Vendor.properties.location.city`. Prefer the specific child field.
- Duplicate representations of the same value are common across the `Vendor.*`, `Vendor.properties.*`, and ECS layers. Pick one layer per query and stay consistent.
- Array indices listed here are the confirmed ceiling in this dump, not a schema guarantee. For records with more entries than the confirmed indices, fall back to `@rawstring`.
- `detection_type` and `report_name` are detection-layer fields surfaced by the detections base search, not fields of the raw Entra ingest, so they will not appear in a field inventory taken from raw records.
- The highest-value normalization step remaining is confirming which `Vendor.category` values populate which payload groups, so that queries can filter by category before touching category-specific fields.
