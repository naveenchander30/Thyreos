package seclang

import "strings"

// passedOn are the directives Parse returns as Directive, by lower-case name. Those of
// ModSecurity and Coraza that are missing here (SecRuleScript, SecRemoteRules, SecDataset, ...)
// need code this project does not have, so they are errors like any unknown name.
var passedOn = func() map[string]string {
	m := map[string]string{}
	for _, name := range strings.Fields(`
		SecArgumentSeparator SecArgumentsLimit
		SecAuditEngine SecAuditLog SecAuditLogDirMode SecAuditLogFileMode SecAuditLogFormat
		SecAuditLogParts SecAuditLogRelevantStatus SecAuditLogStorageDir SecAuditLogType
		SecCollectionTimeout SecComponentSignature SecCookieFormat SecDataDir
		SecDebugLog SecDebugLogLevel
		SecPcreMatchLimit SecPcreMatchLimitRecursion
		SecRequestBodyAccess SecRequestBodyInMemoryLimit SecRequestBodyJsonDepthLimit
		SecRequestBodyLimit SecRequestBodyLimitAction SecRequestBodyNoFilesLimit
		SecResponseBodyAccess SecResponseBodyJsonDepthLimit SecResponseBodyLimit
		SecResponseBodyLimitAction SecResponseBodyMimeType SecResponseBodyMimeTypesClear
		SecRuleEngine SecRulePerfTime SecRuleRemoveById SecRuleRemoveByMsg SecRuleRemoveByTag
		SecRuleUpdateActionById SecRxPreFilter
		SecSensorId SecServerSignature SecStatusEngine SecTmpDir SecTmpSaveUploadedFiles
		SecUnicodeMapFile SecUploadDir SecUploadFileLimit SecUploadFileMode SecUploadKeepFiles
		SecWebAppId`) {
		m[strings.ToLower(name)] = name
	}
	return m
}()
