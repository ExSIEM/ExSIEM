/**
 * The generic JSON dispatcher: every JSON-shaped line that no text gate
 * claimed is parsed here and handed to the vendor parser whose keys it
 * carries, falling through to a generic record.
 *
 * Lifted verbatim out of server/logParsers.ts under the module-size ratchet
 * (tests/module-size-ratchet.test.ts, M-15). It is where the JSON key lists
 * grow one product at a time, so it lives in a bounded module of its own:
 * parseLogLineInternal is its only caller, and the source-reading gates read
 * the parser corpus (logParsers.ts plus server/parsers/*.ts), so their pins
 * follow the code here.
 */
import { parseJamfProtectAlert } from "./vendorForms2";
import { parseTrendVisionOneWorkbench, parseCrowdStrikeFdr, parseAzureFirewallStructured } from "./vendorForms";
import {
  NormalizedLog, _ng3Json, _parseJsonMemo, _restorePrimitiveCoercion, _str,
} from "./common";
// The ONE generic JSON reader, and the key set the fast path below tests
// against. All three doors into the fallback — the fast path, the end of the
// dispatch chain and the catch — call this same function.
import { _GENERIC_JSON_KEYS, _buildGenericJsonResult } from "./jsonGenericFallback";
import { JSON_PART_COUNT, JSON_PART_KEYS } from "./jsonDispatchPartKeys";
import {
  parseAIControlPlaneJson, parseAzureLog, parseCloudTrail, parseCloudflare, parseContainerLog, parseEDRJson, parseGCPAuditLog, parseMCPJson,
  parseMcAfeeJSON, parseSuricataEVE,
} from "./pack01-cef";
import {
  parseAWSWAF, parseAkamai, parseAzureADSignIn, parseCarbonBlack, parseDuo, parseESET, parseElasticsearchAudit, parseGoogleWorkspace, parseGuardDuty,
  parseImperva, parseMessageTrace, parseMimecast, parseMongoDB, parseOffice365, parseOkta, parseOneLogin, parseProofpoint, parseSentinelOne,
  parseSophosCentral, parseTrendMicro, parseUniFi, parseZscaler,
} from "./pack02-sonicwall";
import {
  parseHashiCorpHclogJson, parseTraefik, parseVaultAudit,
} from "./pack03-apache-tomcat";
import {
  parseAkamaiEtpJson,
} from "./pack07-aws-bedrock-azure-openai-google-vertex-ai-hu";
import {
  parseAnomaliExtJson, parseAnsibleTowerExtJson, parseAppViewXJsonB144, parseArubaClearPassExtJson,
  parseAuthentic8Json, parseAwarenessTechJson, parseAwsCdkJson, parseAzureCdnJson, parseBeyondTrustPsmJson,
  parseBradfordNacJson, parseBroadcomDlpJson, parseCalypsoAiJson, parseCarbonBlackExtJson, parseCatoJsonB143,
  parseCentrifyJson, parseCertManagerJsonB144, parseCheckovB166Json, parseCiscoEmailExtJson, parseCiscoIseExtJson, parseCloudFrontJsonB161,
  parseContrastSecJson, parseCorelight2Json, parseCrossplaneB189Json, parseCybehavenJson, parseCyberArkPsmJson, parseCybereasonExtJson,
  parseCywareB173Json, parseD3SecurityB171Json, parseDataDomeJsonB141, parseDatadogAsmJson, parseDigiCertJsonB144,
  parseDigitalGuardianJsonB142, parseDtexJson, parseEclecticIqJson, parseEricomJson, parseExtraHopExtJson, parseFalcosidekickJson,
  parseFastlyWafJson, parseForcepointDlpJson, parseForescoutExtJson, parseFortisdwanJson, parseGarrisonJson, parseGigamonJson, parseHiddenLayerJson,
  parseHumanSecurityJson, parseImpervaCdnJson, parseIngenicoJson, parseJscramblerJson, parseKicsJson, parseKountJson, parseKubeArmorExtJson,
  parseMandiantAdvJson, parseMcAfeeDlpExtJson, parseMenloJson, parseMitreNavJson, parseModelScanJson, parseMorphisecExtJson,
  parseNcrJson, parseNetflowB169Json, parseNetskopesDlpJson, parseNightfallJsonB142, parseObserveItJson, parsePerimeterXJson,
  parsePrismaSdwanJson, parseProtectAiJson, parsePulsePolicyJson, parsePulumiJson, parseReaQtaExtJson,
  parseRecordedFutureExtJson, parseRfHuntJson, parseRiskifiedJson, parseRobustIntelJson, parseScrutinizerJson,
  parseSectigoJsonB144, parseShuffleJson, parseSignalSciJson, parseSnykIacJson, parseSqreenJson, parseSquareJson,
  parseSshBastionJson, parseSwimlaneSyslogJson, parseSymantecDlpExtJson, parseSymantecRbiJson, parseSysdigSecureB167Json, parseTaniumExtJson,
  parseTeramindJson, parseTerraformCloudJson, parseTerrascanB166Json, parseTetragonB167Json, parseTfsecB166Json, parseThreatQExtJson,
  parseTinesExtJson, parseToastPosJson, parseTorqExtJson, parseTqHuntJson, parseTraceeB167Json, parseVeloCloudJson,
  parseVenafiJsonB144, parseVeriatoJson, parseVerifoneJson, parseViptelaJson, parseWallixSessionJson, parseZscalerDlpJson,
} from "./pack08-stellar-cyber-hunters-ai-code42-incydr-threa";
import {
  parseA10NetworksJson, parseAbbJson, parseActimizeJsonB149, parseActiveMqJson, parseAppDynamicsJson, parseAppMeshJson,
  parseAquaWaveB196Json, parseAquaWaveJson, parseArgusCyberJson, parseAttackerKbJson, parseAutocryptJson, parseAviNetworksJson, parseAwsIotJson,
  parseAwsSecLakeJson, parseAzureDevOpsJson, parseAzureFuncJson, parseAzureIotJson, parseBeyondCorpJson,
  parseBigIdExtJson, parseBigQueryExtJson, parseBioCatchJson, parseBitbucketJsonB157,
  parseBoschVideoJson, parseBottomlineJson, parseC2ASecurityJson, parseCaAcf2Json, parseCernerJson, parseCfAccessJson, parseCfGamingJson,
  parseCfWorkersJson, parseCiscoIosXrJson, parseCitrixAdcJson, parseCofenseB155Json, parseConsulConnectJsonB159,
  parseDatabricksExtJson, parseDatadogApmJson, parseDellPowerStoreJson, parseDeltaControlsJson, parseDepTrackJson,
  parseDynatraceExtJson, parseElasticApmJson, parseEmersonDeltaVJson,
  parseEntrustPqcJson, parseEnvoyJson, parseEpicEhrJson, parseEricssonOssJson, parseExterroJson, parseF5BigIpExtJson,
  parseFastlyComputeJson, parseFeaturespaceJsonB149, parseFossaJson, parseGameLiftJson, parseGameShieldJson, parseGcpFuncJson,
  parseGeGridJson, parseGeProficyJson, parseGenetecJson, parseGerritJson, parseGithubAdvSecJson, parseGitlabSastJson,
  parseGuardKnoxJson, parseGuardiumExtJson, parseHoneywellBmsJson, parseHoneywellEnergyJson, parseHoneywellExperionJson,
  parseHpeNimbleJson, parseHuaweiU2000Json, parseIbmQuantumSafeJson, parseIbmSpectrumJson, parseIllumioJson, parseImpervaDamJson, parseImprivataJson,
  parseInTotoJsonB156, parseInfosecIqJson, parseInmarsatJson, parseIridiumJson, parseIstioJsonB159, parseJohnsonCtrlJson,
  parseJunosExtJson, parseKafkaJson, parseKmsPqcJson, parseKnowBe4JsonB155,
  parseLaceworkExtJson, parseLambdaJson, parseLenelJson, parseLinkerdJsonB159,
  parseMcAfeeDamB181Json, parseMeditechJson, parseMilestoneXprotectJson,
  parseNatsJson, parseNetAppOntapExtJson, parseNetskopeB148Json, parseNewRelicExtJson, parseNiceActimizeJson, parseNokiaNetActJson, parseNuanceJson,
  parseNuixJson, parseNvdFeedJson, parseOneTrustExtJson, parseOracleAuditVaultJson, parseOrcaExtJson,
  parseOsiSoftPiJson, parsePalantirJson, parsePaloPqcJson, parsePrismaExtJson, parsePrivitarJson,
  parseProofpointSaJson, parsePulsarJson, parsePureStorageJson, parseRabbitMqJson, parseRacfExtJson, parseRadwareJson, parseRedshiftExtJson,
  parseRelativityJson, parseSchneiderBmsJson, parseSchneiderElecJson, parseSecuritiAiJson, parseSiemensDesigoJson,
  parseSiemensEnergyJson, parseSigstoreJson, parseSlsaJson, parseSnowflakeExtJson, parseSoftwareHouseJson, parseStarlinkJson, parseSteamGuardJson,
  parseThalesPqcJson, parseTopSecretJson, parseTrustArcJson, parseTrustwaveDbJson, parseUpstreamJson,
  parseVanguardJson, parseVeritasEdiscJson, parseWizExtJson, parseYokogawaJson,
  parseZSecureJson, parseZlTechJson, parseZosJson, parseZscalerZpaJson,
} from "./pack09-batch-194-json-parsers-kube-bench-kube-hunte";
import {
  parseATTUSMJson, parseAWSCognitoJson, parseAWSEKSJson, parseAWSElastiCacheJson, parseAWSGlueJson, parseAWSKinesisJson, parseAWSLambdaJson,
  parseAWSRDSJson, parseAWSRedshiftJson, parseAWSSNSJson, parseAWSSQSJson, parseAbnormalSecurityJson, parseActimizeJson, parseAgariEmailJson,
  parseAlertLogicJson, parseAmbassadorJson, parseAnchoreJsonB146, parseApigeeJson, parseArcherGRCJson, parseArconJson,
  parseArconPAMJson, parseArea1EmailJson, parseAristaEOSJson, parseArmisPlatformJson, parseArubaClpJson, parseAsanaJson, parseAsteriskJson,
  parseAttivoJson, parseAwakeSecurityJson, parseAxoniusJson, parseAzureContainerRegistryJson, parseAzureEventHubJson, parseAzureMonitorJson,
  parseAzureStorageJson, parseBetterStackJson, parseBlackBerryUEMJson, parseCentreonJson, parseCequenceJson, parseCheckmarxSastJson,
  parseChefAuditJson, parseCiscoCrossworkJson, parseCiscoNexusJson, parseCiscoSecureEndpointJson, parseCiscoThousandEyesJson, parseCiscoWLCJson,
  parseCiscoWlcExtJson, parseClairJson, parseClarotyPlatformJson, parseCohesityB139Json, parseCommvaultExtJson, parseConsulAuditJson,
  parseConsulConnectJson, parseCounterCraftJson, parseCriblJsonB147, parseCyberXJson, parseCyberarkPtaJson, parseCylanceOPTICSJson,
  parseCymmetriaJson, parseD3SOARJson, parseDataDomeJson, parseDevoJson, parseDockerScoutJson, parseDragosPlatformJson, parseDuoSecurityJson,
  parseExabeamJson, parseExtremeNetworksJson, parseFalcoExtJson, parseFeaturespaceJson, parseFluentdJsonB147, parseFortiApJson, parseFortiSIEMJson,
  parseFreeRADIUSJson, parseFreeSWITCHJson, parseFreshdeskJson, parseGCPCloudSQLJson, parseGCPDataflowJson, parseGCPIAMJson, parseGCPPubSubJson,
  parseGCPSpannerJson, parseGatewatcherJson, parseGitGuardianJson, parseGlooGatewayJson, parseGravwellJson, parseGraylogExtJson, parseHPEArubaJson,
  parseHaloITSMJson, parseHarfangLabJson, parseHubspotJson, parseHyperDXJson, parseIBMVerifyJson, parseIcingaJson, parseIllusiveJson,
  parseIndegyJson, parseIntercomJson, parseIronscalesJson, parseIvantiITSMJson, parseIvantiMobileIronJson, parseJamfProJson,
  parseJiraServiceManagementJson, parseJumioJson, parseJuniperEXJson, parseJuniperMistExtJson, parseKamailioJson, parseKubeArmorJson, parseKumaJson,
  parseLastlineJson, parseLogPointJson, parseLogSentinelJson, parseLogicGateJson, parseLogicMonitorJson, parseLogstashJsonB147,
  parseMSDefenderCloudAppsJson, parseManageEngineServiceDeskJson, parseMatrix42Json, parseMattermostJson, parseMcAfeeMVISIONCloudJson,
  parseMedigateHealthJson, parseMedigateJson, parseMetricStreamJson, parseMicrosoftIntuneJson, parseMicrosoftNPSJson, parseMicrosoftTeamsJson,
  parseNGINXPlusAPIJson, parseNetCrunchJson, parseNetskopeSSEJson, parseNonameJson, parseNotaryJson, parseNotionJson, parseNozomiNetworksJson,
  parseObserviumJson, parseOneTrustJson, parseOpManagerJson, parseOpenObserveJson, parseOpenSSFScorecardJson, parseOpenVASJson, parseOrdrJson,
  parsePacketFenceJson, parsePacketbeatJson, parsePrismaAccessJson, parsePuppetAuditJson, parseQualysVMDRJson, parseRSAAuthManagerJson,
  parseRancherJson, parseRapid7InsightVMJson, parseRiverbedJson, parseRubrikJson, parseRuckusExtJson, parseRuckusSmartZoneJson,
  parseSAPSolutionManagerJson, parseSalesforceServiceCloudJson, parseSaltSecurityJson, parseSecurityOnionJson, parseSemgrepB138Json,
  parseSenhaseguaJson, parseSenhaseguraJson, parseServiceNowGRCJson, parseSevOneJson, parseShuffleSOARJson, parseSigNozJson, parseSnykContainerJson,
  parseSnykSastJson, parseStamusNetworksJson, parseStellarCyberJson, parseSumsubJson, parseSwimLaneJson, parseSymantecCloudSOCJson, parseSysAidJson,
  parseSysdigB146Json, parseTenableSCJson, parseTraceableJson, parseTrapXJson, parseTrelloJson, parseTwilioJson, parseVMwareNSXJson,
  parseVMwareWorkspaceONEJson, parseVadeSecureJson, parseVaultExtJson, parseVectorJson, parseVeeamJson, parseVeracodeJson, parseVonageJson,
  parseWallixJson, parseWhatsUpGoldJson, parseZarfJson, parseZendeskJson, parseZertoB139Json, parseZingboxJson, parseZscalerZIAJson,
} from "./pack10-batch-147-json-parsers-logstash-fluentd-vect";
import {
  parseAWSAPIGatewayJson, parseAWSBedrockJson, parseAirflowJson, parseAkamaiETPJson, parseAkamaiKonaJson, parseApacheCamelJson, parseApacheDruidJson,
  parseApachePulsarJson, parseApigeeGatewayJson, parseAppgateJson, parseArgoCDJson, parseArgoRolloutsJson, parseAvananJson,
  parseAzureAPIManagementJson, parseAzureOpenAIJson, parseBarracudaESSJson, parseBarracudaWAFJson, parseBetterUptimeJson, parseBitbucketAuditJson,
  parseBrakemanFlatJson, parseBroadcomEmailJson, parseCamundaBPMJson, parseChainguardEnforceJson, parseChecklyJson, parseChromeReportingJson,
  parseCiliumJson, parseCiscoSecureEmailJson, parseClickHouseJson, parseCloudCustodianJson, parseCockroachDBJson, parseCodeQLJson, parseCohereJson,
  parseCohesityAlertJson, parseCommvaultEventJson, parseConductorJson, parseCosignJson, parseCrossplaneJson, parseCymulateJson, parseCywareJson,
  parseD3SecurityJson, parseDTEXJson, parseDagsterJson, parseDataSunriseJson, parseDebeziumJson, parseDenyAllWAFJson, parseDigitalGuardianJson,
  parseDmarcReportJson, parseF5SilverlineJson, parseFalcoSyslogJson, parseFastlyNGWAFJson, parseFleetDMJson, parseFluxCDJson, parseFortiWebJson,
  parseFugueCloudJson, parseGHASJson, parseGenetecAccessJson, parseGigamonThreatInsightJson, parseGitLabAuditJson, parseGosecJson, parseGurucuLJson,
  parseHarnessCICDJson, parseHorusecJson, parseHubbleJson, parseHuggingFaceJson, parseImpervaCloudWAFJson, parseImpervaSecureSphereJson,
  parseInTotoJson, parseInstanaJson, parseIntuneJson, parseJamfWebhookJson, parseKafkaConnectJson, parseKandjiJson, parseKeycloakEventJson,
  parseKubeflowPipelinesJson, parseLangSmithJson, parseLumuNetworksJson, parseMLflowJson, parseMaaS360Json, parseMcAfeeDamJson, parseMeilisearchJson,
  parseMenloSecurityJson, parseMilvusJson, parseMimecastTTPJson, parseMobileIronJson, parseMuleSoftGatewayJson, parseNATSServerJson,
  parseNightfallJson, parseNutanixAuditJson, parseObserveITJson, parseOnvifCameraJson, parseOpenAIAPIJson, parseOpenShiftJson, parseOracleAVDFJson,
  parseOtIdsJson, parsePenteraJson, parsePerconaAuditJson, parsePerimeter81Json, parsePgBouncerJson, parsePineconeJson, parsePingdomJson,
  parsePixieJson, parsePowerScaleJson, parsePrefectJson, parseProxySQLJson, parsePuppetEnterpriseJson, parseQNAPJson, parseQdrantJson,
  parseRSAArcherJson, parseRadwareAppWallJson, parseRandoriJson, parseReblazeJson, parseRedpandaJson, parseRekorJson, parseRiskReconJson,
  parseRobustaJson, parseRspamdJson, parseRubrikEventJson, parseSaltStackJson, parseScyllaDBJson, parseSecurityScorecardJson,
  parseServiceNowAuditJson, parseSolarWindsDAMJson, parseSpinnakerJson, parseStyradasJson, parseSucuriWAFJson, parseSyftJson, parseSymantecDLPJson,
  parseSynologyJson, parseSysdigEnterpriseJson, parseTektonJson, parseTemporalJson, parseTessianJson, parseTiDBJson, parseTykGatewayJson,
  parseTypesenseJson, parseUptimeRobotJson, parseVersaNetworksJson, parseVertexAIJson, parseWeaviateJson, parseWorkdayJson, parseWorkspaceONEJson,
  parseXMCyberJson, parseZapJson, parseZeebeJson, parseZoomWebhookJson,
} from "./pack11-batch-105-json-parsers";
import {
  parseAWSIAMJson, parseAWSS3Json, parseAnyRunJson, parseApacheNiFiJson, parseAquaSecurityJson, parseArcserveJson, parseArcticWolfJson,
  parseAzureBlobJson, parseAzureNSGFlowJson, parseBackupExecJson, parseBitbucketJson, parseBlueVoyantJson, parseCheckPointVPNJson, parseCiscoASAJson,
  parseCiscoAnyConnectJson, parseCiscoIOSJson, parseCitrixGatewayJson, parseClarotyJson, parseCode42IncydrJson, parseCommvaultJson,
  parseConfluenceJson, parseConnectWiseSIEMJson, parseContainerdJson, parseCortexXSOARJson, parseCowrieJson, parseCuckooJson, parseCyberArkEPMJson,
  parseDatabricksJson, parseDeepwatchJson, parseDellEMCPowerScaleJson, parseDragosJson, parseDruvaInSyncJson, parseEgnyteJson, parseExpelJson,
  parseFluentBitJson, parseFluentdJson, parseForeScoutJson, parseFortiClientVPNJson, parseFortiGateJson, parseGCPVPCFlowJson, parseGlastopfJson,
  parseHuntersJson, parseHybridAnalysisJson, parseIBMQRadarJson, parseIstioJson, parseKubeAuditJson, parseKubeHunterJson, parseKubeScoreJson,
  parseKyvernoJson, parseLinkerdJson, parseLogstashJson, parseMSDefenderXDRJson, parseNetAppONTAPJson, parseOpenCanaryJson, parsePagerDutyJson,
  parseRSANetWitnessJson, parseRedCanaryJson, parseRedshiftJson, parseSecuronixJson, parseSentinelOneJson, parseServiceNowJson, parseShodanAlertJson,
  parseSpireJson, parseSplunkESJson, parseTPotJson, parseTelegrafJson, parseTenableOTJson, parseTheHiveJson, parseThreatConnectJson,
  parseTrellixJson, parseVMwarevSphereJson, parseVectorPipelineJson, parseVeritasNetBackupJson, parseZeekJson, parseZeroTierJson, parseZertoJson,
  parseZoomJson,
} from "./pack12-batch-80-json-parsers";
import {
  parseAWSIAMAccessAnalyzerJson, parseAWSSecurityLakeJson, parseAbsoluteSecurityJson, parseAppViewXJson, parseArubaClearPassJson,
  parseAzureFirewallJson, parseCarbonBlackAppControlJson, parseCertManagerJson, parseCheckPointInfinityJson, parseCiscoDuoJson,
  parseCiscoStealthwatchJson, parseCiscoThreatGridJson, parseCoralogixJson, parseDatadogSecurityJson, parseDelineaJson, parseDigiCertJson,
  parseDynatraceSecurityJson, parseElasticSecurityJson, parseEntrustHSMJson, parseEsetEndpointJson, parseF5BIGIPJson, parseFalcoRuntimeJson,
  parseFortiNACJson, parseGoogleCloudIDSJson, parseGraylogJson, parseHashiCorpVaultJson, parseIBMXForceExchangeJson, parseImpervaJson,
  parseIvantiEPMMJson, parseJFrogXrayJson, parseJamfJson, parseJuniperSRXJson, parseKnowBe4Json, parseLaceworkJson, parseLogRhythmJson, parseMDIJson,
  parseMSDefenderForCloudJson, parseMSEntraIDJson, parseMSIntuneJson, parseMSSentinelJson, parseMicrosoftDefenderIoTJson,
  parseMicrosoftGraphSecurityJson, parseNewRelicSecurityJson, parseOWASPZAPJson, parseOktaWorkforceJson, parseOneIdentityJson,
  parsePaloAltoPanoramaJson, parsePrismaCloudJson, parseQualysCSAMJson, parseRapid7InsightIDRJson, parseSailPointIIQJson, parseSailPointINowJson,
  parseSectigoJson, parseSentinelOneRangerJson, parseSnykOSSJson, parseSonatypeNexusJson, parseSophosInterceptXJson, parseSplunkNotableJson,
  parseTaniumThreatJson, parseTenableIOJson, parseVenafiJson, parseWizJson, parseZscalerInternetAccessJson,
} from "./pack14-more-endpoint-email-security";
import {
  parseAWSCloudWatchAlarmJson, parseAWSDetectiveJson, parseAWSDevOpsGuru, parseAWSIdentityCenterJson, parseAWSOrganizationsJson,
  parseAWSRoute53ResolverJson, parseAWSSSMJson, parseAWSSecretsManagerJson, parseAWSShieldJson, parseAcronisJson, parseAnchoreJson,
  parseArkimeMolochJson, parseAuditbeatJson, parseAvastAVGJson, parseAzureADPIMJson, parseAzureADRiskEventJson, parseAzureAKSAuditJson,
  parseAzureAppServiceJson, parseAzureConditionalAccessJson, parseAzureSQLAuditJson, parseBMCHelixJson, parseBanditJson, parseBigPandaJson,
  parseBrakemanJson, parseCarbonBlackEDRJson, parseCheckmarxJson, parseCheckovJson, parseChefInSpecJson, parseContrastSecurity,
  parseCortexXDREnrichedJson, parseCrowdStrikeDeviceControlJson, parseCrowdStrikeLogscaleJson, parseCrowdStrikeOverWatchJson,
  parseCrowdStrikeRTRJson, parseDattoJson, parseDynatrace, parseExchangeOnlineJson, parseFortifySSC, parseFreshserviceJson,
  parseGCPArtifactRegistryJson, parseGCPBeyondCorpJson, parseGCPBigQueryJson, parseGCPCloudBuildJson, parseGCPCloudRunJson, parseGitGuardian,
  parseGitHubAdvancedSecurity, parseGitLabSecurityJson, parseGoSecJson, parseGoogleWorkspaceAdminJson, parseGoogleWorkspaceLoginJson,
  parseGoogleWorkspaceTokenJson, parseGrafanaOnCallJson, parseGrype, parseHarborRegistry, parseInvictiJson, parseJFrogArtifactoryJson,
  parseJiraWebhook, parseKICSJson, parseKubeBench, parseKubeauditJson, parseKubescape, parseMSDefenderEndpointRich, parseMSTeamsJson, parseMaaS360,
  parseMend, parseNetScoutArborJson, parseNeuVectorJson, parseNexpose, parseNmapJson, parseNtopngJson, parseNucleiJson, parseOpenSCAPJson,
  parseOpenSearchSecurityJson, parseOpsGenieJson, parseProwlerJson, parseScoutSuite, parseSemgrepJson, parseSentinelOneDeepVizJson,
  parseSignalSciencesJson, parseSkyhighSecurityJson, parseSonarQube, parseSonatypeLifecycleJson, parseStackRoxACS, parseSysmonJson,
  parseTailscaleJson, parseTerrascan, parseTetragonJson, parseTfsecJson, parseThalesCipherTrustJson, parseTraceeJson, parseTrellixATDJson,
  parseTrellixDLPJson, parseTrivyJson, parseTruffleHogJson, parseTwingateJson, parseVeracode, parseVictorOpsJson, parseWallarmJson, parseWebrootJson,
  parseWindowsKerberosJson, parseWindowsLogonJson, parseWindowsPowerShellJson, parseWindowsProcessCreateJson, parseWindowsWMIPersistenceJson,
} from "./pack15-batch-46-json-parsers-google-workspace-audit";
import {
  parseAWSConfigJson, parseAWSInspectorJson, parseAWSMacieJson, parseAWSNetworkFirewallJson, parseAWSSecurityHubFinding, parseAbuseIPDB,
  parseAlgoSec, parseAlienVaultOTX, parseAnomaliJson, parseArmisJson, parseAsimilyJson, parseAttackIQJson, parseAzureADJson, parseAzureDefenderCloud,
  parseAzureFrontDoorJson, parseAzureKeyVaultJson, parseAzureLogicApps, parseBeyondTrustJson, parseBitsightJson, parseBlackpointCyberJson,
  parseBugBounty, parseCensysHost, parseCheckPointCloudGuard, parseCheckPointHarmonyJson, parseCiscoFMCJson, parseCiscoMerakiJson, parseCiscoTalos,
  parseCloudFrontJson, parseCloudflareLogpush, parseCofenseJson, parseCohesityJson, parseContainerScan, parseCortexXDRJson,
  parseCrowdStrikeFalconJson, parseCrowdStrikeIdentityJson, parseCrowdStrikeSpotlightJson, parseCybersixgillJson, parseCynet360Json,
  parseDigitalOcean, parseEOPAlert, parseElasticAgentWindowsEvent, parseEmailThreat, parseEntraIDProtection, parseFireMon, parseFlashpointJson,
  parseFortinacJson, parseGCPAuditJson, parseGCPCloudArmorJson, parseGCPCloudRun, parseGCPSCCFinding, parseGCPSecurityCommandCenter,
  parseGrafanaLokiJson, parseGreyNoise, parseGuardDutyJson, parseHarfanglabJson, parseIBMCloudJson, parseIBMGuardiumJson, parseIBMResilientJson,
  parseIaCScan, parseInsightVM, parseKasperskyJson, parseLinode, parseLookout, parseM365DefenderIncident, parseMCASAlert, parseMSDefenderEndpoint,
  parseMSSQLExtEventsJson, parseMandiantJson, parseMicrosoftPurview, parseMicrosoftSentinelSecurityEvent, parseMongoDBAtlasJson, parseMorphisecJson,
  parseMySQLAuditJson, parseNXLogWindowsEvent, parseNagiosJson, parseNessusScanJson, parseNetwrixJson, parseOCIAuditJson, parseOneLoginJson,
  parseOpenCTI, parseOpenStackKeystoneJson, parseOpenTelemetryJson, parseOrcaSecurityJson, parsePhishTank, parsePingIdentityJson,
  parsePostgreSQLAuditJson, parsePowerPlatformAudit, parseProofpointTAPJson, parseProxmoxJson, parsePulsedive, parseQualysJson, parseRecordedFuture,
  parseRunZeroJson, parseSafeBreachJson, parseSaviyntJson, parseSekoiaIOJson, parseSemgrep, parseSharePointAudit, parseShodanHost,
  parseSiemplifyJson, parseSilverfortJson, parseSophosInterceptX, parseStamusNetworks, parseSublimeSecurityJson, parseSumoInfra,
  parseTencentCloudJson, parseThreatQJson, parseTorqJson, parseTrellixEDR, parseTrellixHelixJson, parseTrellixNXJson, parseVMwarevCenter,
  parseVaronisJson, parseVelociraptorFlowJson, parseVelociraptorJson, parseVirusTotal, parseWildFireJson, parseWindowsDefenderJson,
  parseWindowsGPOEvent, parseWindowsRDPEvent, parseWindowsScheduledTaskEvent, parseWindowsSecurityAuditJson, parseWindowsServiceEvent,
  parseWinlogbeat, parseZabbixJson, parseZeroFoxJson, parseZscalerZIA,
} from "./pack16-batch-33-json-parsers-email-security-pam-ide";
import {
  parseAWSSecurityHub, parseAqua, parseArgoCD, parseAuth0TenantLog, parseAzureDevOps, parseAzureAppGwJson, parseNomadAuditEvent, parseDefenderAdvancedHunting, parseAzureFirewall, parseAzureSentinel, parseBitdefender,
  parseBoxEvents, parseCarbonBlackCloud, parseCiscoAMP, parseCiscoUmbrella, parseClaroty, parseCloudWatchJson, parseCorelight, parseCortexXDR,
  parseCyberArkJson, parseCybereason, parseCylance, parseDarktrace, parseDeception, parseDeepInstinct, parseDefenderIdentity, parseDragos,
  parseExabeam, parseExtraHop, parseExtraHopJson, parseFalcoJson, parseGCPSCC, parseGELF, parseGitHubActions, parseGitHubAudit, parseGitLabAudit,
  parseHuntress, parseIllumio, parseInsightIDR, parseInsightIDRAlert, parseJamf, parseJumpCloud, parseK8sAudit, parseKongGateway, parseLacework,
  parseLastPassReport, parseMISP, parseMSDefenderXDR, parseMalwarebytes, parseMicrosoftIntune, parseNessusScan, parseNetskope, parseNozomi,
  parseOPAGatekeeper, parseOnePasswordEvent, parseOrca, parseOsqueryJson, parsePantherSIEM, parsePingFederate, parsePingOneAudit, parsePrismaCloud,
  parseQRadar, parseQRadarJson, parseQualys, parseRapid7, parseSailPoint, parseSalesforce, parseSecureworks, parseSecuronix, parseSlackAudit,
  parseSnowflake, parseSnyk, parseSnykIssue, parseSophosXGJson, parseStamus, parseStrongDM, parseSumoCSE, parseSumoLogic, parseSysdig,
  parseSysdigSecure, parseTanium, parseTeleportJson, parseTenable, parseTerraformCloud, parseThreatLocker, parseTrendMicroXDR, parseTwistlock,
  parseVectra, parseVectraJson, parseWithSecure, parseWiz, parseXSOARJson, parseZscalerZPA,
} from "./pack17-batch-15-json-parsers";
import {
  _houseCategory, parseAbnormalSecurity, parseAppDynamics, parseArea1, parseAtlassian, parseAuth0Log,
  parseBarracudaWebGateway, parseCaddyAccess, parseCatoJson, parseChronicle, parseCiscoSecureX, parseCiscoWebexJson, parseCloudflareAccessAudit,
  parseCloudflareGatewayDns, parseCloudflareGatewayHttp, parseCribl, parseDatadog, parseDockerEngineEvent, parseDropbox, parseElasticECS,
  parseElasticSecurity, parseFireEyeHX, parseForescoutJson, parseGlobalProtectJson, parseGoogleDrive, parseHumio, parseJuniperMistJson, parseMSTeams,
  parseMimecastJson, parseModSecurityAudit, parseNetflowJson, parseNewRelic, parseNutanixJson, parseObsidian, parseOktaV2, parsePagerDuty,
  parsePingOneJson, parseProofpointTAP, parseRubrik, parseServiceNow, parseSnort3Alert, parseSplunkHEC, parseSwimlaneSoar, parseTenableCloud,
  parseThousandEyes, parseTines, parseWorkday,
} from "./pack18-pingone";

// The key gate can be switched off so a test can run the same document through
// the ungated chain and compare. Nothing in the server turns it off.
const _K_ANY: { has(k: string): boolean } = { has: () => true };
let _keyGateOff = false;
export function _setJsonKeyGateForTest(on: boolean): void { _keyGateOff = !on; }
// How many documents went past the generic-only fast path into the vendor chain.
// tests/one-json-reader-answers-every-door.test.ts reads it to prove the fast
// path still fires; it used to infer that from a timing ratio, which stopped
// being measurable once the chain itself became cheap.
let _chainRuns = 0;
export function _jsonChainRunsForTest(): number { return _chainRuns; }
/** The keys of the line as the line-taking parsers will see it; null when it is not a plain object. */
function _lineKeys(line: string): Set<string> | null {
  let root: unknown;
  try { root = _parseJsonMemo(line); } catch { return null; }
  if (!root || typeof root !== "object" || Array.isArray(root)) return null;
  return new Set(Object.keys(root));
}

// key → the skippable parts whose gates name it. Built once from the generated
// table; _ALWAYS marks the parts that are not in it.
const _PARTS_OF_KEY = new Map<string, number[]>();
const _ALWAYS = new Uint8Array(JSON_PART_COUNT + 1).fill(1);
for (const [part, keys] of JSON_PART_KEYS) {
  _ALWAYS[part] = 0;
  for (const k of keys) { const at = _PARTS_OF_KEY.get(k); if (at) at.push(part); else _PARTS_OF_KEY.set(k, [part]); }
}
const _ALL_PARTS = new Uint8Array(JSON_PART_COUNT + 1).fill(1);
/** The parts a line would enter — for the test that pins what the index buys. */
export function _partsEnteredForTest(line: string): number[] {
  const obj = JSON.parse(line);
  const run = _partsToRun(Object.keys(obj), _lineKeys(line));
  const out: number[] = [];
  for (let i = 1; i < run.length; i++) if (run[i] === 1) out.push(i);
  return out;
}
/** 1 for each part to enter. `docKeys` null = gating off; `lineKeys` null = the line is not a plain object. */
function _partsToRun(docKeys: string[] | null, lineKeys: Set<string> | null): Uint8Array {
  if (docKeys === null || lineKeys === null) return _ALL_PARTS;
  const run = _ALWAYS.slice();
  for (let i = 0; i < docKeys.length; i++) { const at = _PARTS_OF_KEY.get(docKeys[i]); if (at) for (let j = 0; j < at.length; j++) run[at[j]] = 1; }
  for (const k of lineKeys) { const at = _PARTS_OF_KEY.get(k); if (at) for (let j = 0; j < at.length; j++) run[at[j]] = 1; }
  return run;
}

export function parseJSON(line: string): NormalizedLog | null {
  const NG = _ng3Json(line);
  // Accept three shapes:
  //  1. Pure JSON object — '{"...":"..."}'
  //  2. JSON array — '[{...}, {...}]' → parse the FIRST element so something
  //     gets stored; we don't synthesize multiple events from one line.
  //  3. Text prefix + JSON suffix — '2026-06-02 22:00:00 INFO worker: {"event":...}'
  //     Common in Docker / k8s / app logs. Strip everything up to the first
  //     '{' and try JSON parse from there.
  let candidate = line;
  if (!line.startsWith("{") && !line.startsWith("[")) {
    const firstBrace = line.indexOf("{");
    if (firstBrace >= 0) candidate = line.slice(firstBrace);
    else return null;
  }
  // `obj` is hoisted so the catch below can still salvage the record — see the
  // comment there. Everything after the parse runs inside one try, and that is
  // the whole point of the change.
  let obj: any = null;
  try {
    // `{"toString": null}` is ordinary JSON, and JSON.parse hands it back as an
    // own data property shadowing Object.prototype.toString — so ANY coercion of
    // that object throws. Since everything after this parse runs inside ONE try
    // (see below), a single such field aborts the whole JSON chain: 724 of the
    // 848 object-taking parsers throw on it, and the record loses its vendor and
    // lands in generic `json`, which does not populate the columns rules read.
    // Restored here as well as in _parseJsonMemo because this is the parse the
    // object-taking parsers are actually handed.
    obj = _restorePrimitiveCoercion(JSON.parse(candidate), candidate);
    // Azure Monitor diagnostic settings ship every log inside {"records":[…]}, and
  // nothing unwrapped it, so NSG flow logs / Key Vault audit / App Gateway WAF and
  // the rest all fell through to the generic handler with their content intact but
  // unread. Unwrap only the SINGLE-record case: a multi-record blob is genuinely N
  // events and taking records[0] would silently discard the rest, which is worse
  // than leaving it to the generic path. Splitting a multi-record blob into N events
  // needs the ingest path, not a one-line-in/one-event-out parser.
  if (obj && !Array.isArray(obj) && Array.isArray(obj.records) && obj.records.length === 1
      && obj.records[0] && typeof obj.records[0] === "object") {
    obj = obj.records[0];
  }
  if (Array.isArray(obj)) {
      if (obj.length === 0 || typeof obj[0] !== "object") return null;
      obj = obj[0];
    }
    if (!obj || typeof obj !== "object") return null;

    // Generic-only fast-path. JSON inputs whose top-level keys are ALL drawn
    // from a small set of universal log fields (message, level, timestamp,
    // source, etc.) can't match any vendor parser — every vendor needs at
    // least one specific field name. Skip the ~300-deep dispatch chain and
    // jump straight to the generic JSON fallback at the bottom. Real bench:
    // json-minimal {"message":"x","level":"info"} drops from 240µs → ~10µs.
    // Trigger: small top-level (≤6 keys) AND every key in the generic set.
    const _objKeys = Object.keys(obj);
    if (_objKeys.length > 0 && _objKeys.length <= 6 && _objKeys.every(k => _GENERIC_JSON_KEYS.has(k))) {
      return _buildGenericJsonResult(obj, line);
    }

    _chainRuns++;

    // K: the document's own top-level keys. A site marked /*key*/ below is only
    // offered the document when it carries the keys that parser's opening guard
    // demands — one Set lookup in place of a call that would return null. The
    // conditions are not hand-written: tools/json-key-gates.ts reads them off
    // each parser's guard and tests/json-dispatch-is-key-gated.test.ts
    // recomputes them, so a gate cannot outlive the guard it was read from.
    // Measured on the bundled server form, a document no vendor claims:
    // 54 µs -> 13 µs (2026-11-15), with the parts and R below.
    const K: { has(k: string): boolean } = _keyGateOff ? _K_ANY : new Set(_objKeys);
    // L: the same, for the parsers that are handed the raw LINE and parse it
    // themselves through _parseJsonMemo. That is a separate parse of the whole
    // line — not `obj`, which may be a record unwrapped from an envelope — so
    // the keys are read from the object those parsers will actually see. When
    // that is not a plain object (an array, a line with a text prefix that does
    // not parse) nothing is gated.
    const _L = _keyGateOff ? null : _lineKeys(line);
    const L: { has(k: string): boolean } = _L ?? _K_ANY;
    // R: which parts of the chain to enter. The chain below is cut into parts
    // (`_partNN`); a part made only of key-gated sites is entered only when the
    // document carries at least one key some gate in it names — otherwise not
    // one of its gates can pass. A part holding anything else always runs.
    const R = _partsToRun(_keyGateOff ? null : _objKeys, _L);
    const _part01 = (): NormalizedLog | null | undefined => {

    // Try specialized JSON parsers first
    // ORDER MATTERS: more-specific parsers must come before less-specific ones
    // to avoid false-positive matches on shared field names.

    const cloudtrail = ((K.has("eventSource")||K.has("eventVersion")||K.has("recipientAccountId")||K.has("requestParameters")||K.has("userIdentity"))&&(K.has("eventSource")||K.has("eventTime")||K.has("eventVersion")||K.has("recipientAccountId")||K.has("requestParameters")||K.has("userIdentity"))&&(K.has("eventSource")||K.has("eventVersion")||K.has("recipientAccountId")||K.has("requestParameters")||K.has("sourceIPAddress")||K.has("userIdentity"))) && (NG.has(6649445)) ? parseCloudTrail(obj) : null; /*key*/ /*lit:eventname*/
    if (cloudtrail) return cloudtrail;

    // Application Gateway's firewall and access logs, before the general
    // diagnostic reader below takes them without their client or their verdict.
    const appGw = (K.has("properties")) ? parseAzureAppGwJson(obj) : null; /*key*/
    if (appGw) return appGw;
    // Defender's raw telemetry stream (category AdvancedHunting-<Table>).
    const mdeStream = (K.has("properties")) ? parseDefenderAdvancedHunting(obj) : null; /*key*/
    if (mdeStream) return mdeStream;
    // CrowdStrike FDR raw sensor events (event_simpleName + aid, no host name).
    const csFdr = (K.has("aid")&&K.has("cid")&&K.has("event_simpleName")) ? parseCrowdStrikeFdr(obj) : null; /*key*/
    if (csFdr) return csFdr;
    // Azure Firewall structured logs (category AZFW…), ahead of the generic Azure reader.
    const azfwStruct = (K.has("properties")) ? parseAzureFirewallStructured(obj) : null; /*key*/
    if (azfwStruct) return azfwStruct;
    // Jamf Protect alert: the event, the Mac and the match are nested under `input`.
    const jamfProtect = (K.has("input")) ? parseJamfProtectAlert(obj) : null; /*key*/
    if (jamfProtect) return jamfProtect;
    // Trend Vision One Workbench alert: host, account and command line are nested.
    const v1wb = ((K.has("impactScope")||K.has("workbenchLink"))&&(K.has("impactScope")||K.has("model"))&&K.has("id")) ? parseTrendVisionOneWorkbench(obj) : null; /*key*/
    if (v1wb) return v1wb;
    // Nomad's audit device. Nothing in the document names the product.
    const nomadAudit = (K.has("payload")&&K.has("event_type")) ? parseNomadAuditEvent(obj) : null; /*key*/
    if (nomadAudit) return nomadAudit;
      return undefined;
    };
    if (R[1] === 1) { const r = _part01(); if (r !== undefined) return r; }
    const _part02 = (): NormalizedLog | null | undefined => {
    // AI control plane runs AHEAD of the generic cloud-audit parsers on purpose:
    // parseAzureLog and parseGCPAuditLog both claim their vendor's AI records on
    // the strength of a resourceId / protoPayload and reduce them to the bare
    // operation name, dropping the model, the principal and the token counts.
    const aiCp = parseAIControlPlaneJson(obj);
    if (aiCp) return aiCp;
    const mcp = (K.has("jsonrpc")) ? parseMCPJson(obj) : null; /*key*/
    if (mcp) return mcp;

    // Intune diagnostic exports carry an Azure-style resourceId, so the
    // generic Azure parser claimed them and dropped user/device/compliance.
    const intuneJ = parseIntuneJson(obj);
    if (intuneJ) return intuneJ;

    const azure = ((K.has("callerIpAddress")||K.has("correlationId")||K.has("identity")||K.has("operationName")||K.has("properties")||K.has("resourceId"))&&(K.has("callerIpAddress")||K.has("identity")||K.has("operationName")||K.has("properties")||K.has("resourceId")||K.has("tenantId"))) ? parseAzureLog(obj) : null; /*key*/
    if (azure) return azure;

    const gcp = ((K.has("logName")||K.has("protoPayload"))) && (NG.has(7369327)||NG.has(7106407)) ? parseGCPAuditLog(obj) : null; /*key*/ /*lit:protopayload,logname*/
    if (gcp) return gcp;

    const cloudflare = ((K.has("CacheCacheStatus")||K.has("ClientRequestHost")||K.has("ClientRequestMethod")||K.has("EdgeResponseStatus")||K.has("EdgeStartTimestamp")||K.has("RayID"))&&(K.has("Action")||K.has("ClientIP"))) && (NG.has(6515817)||NG.has(6382452)) ? parseCloudflare(obj) : null; /*key*/ /*lit:clientip,action*/
    if (cloudflare) return cloudflare;

    const edr = parseEDRJson(obj);
    if (edr) return edr;

    const sentinelone = ((K.has("agentComputerName")||K.has("agentDetectedAt")||K.has("threatInfo"))) && (NG.has(6383461)||NG.has(7628914)) ? parseSentinelOne(obj) : null; /*key*/ /*lit:agentdetectedat,threatinfo,agentcomputername*/
    if (sentinelone) return sentinelone;

    const carbonblack = parseCarbonBlack(obj);
    if (carbonblack) return carbonblack;

    const okta = ((K.has("actor")||K.has("authenticationContext")||K.has("legacyEventType")||K.has("outcome")||K.has("published"))&&(K.has("actor")||K.has("eventType"))) ? parseOkta(obj) : null; /*key*/
    if (okta) return okta;

    const duo = ((K.has("factor")||K.has("integration")||K.has("object")||K.has("result")||K.has("username"))&&(K.has("access_device")||K.has("auth_device")||K.has("event_type")||K.has("factor")||K.has("integration"))&&(K.has("action")||K.has("factor")||K.has("integration")||K.has("result"))) ? parseDuo(obj) : null; /*key*/
    if (duo) return duo;

    // GELF: very distinctive signature (version="1.1" + short_message + host),
    // no risk of collision. Hoisted from late dispatch to save ~170us per call
    // on Graylog-shaped events.
    if (obj.version === "1.1" && typeof obj.short_message === "string" && typeof obj.host === "string") {
      const gelfEarly = (K.has("short_message")&&K.has("version")&&K.has("host")) ? parseGELF(obj) : null; /*key*/
      if (gelfEarly) return gelfEarly;
    }

    // Elasticsearch before Zscaler: Elasticsearch has an 'event' object; Zscaler needs ClientIP
    const esAudit = ((K.has("audit")||K.has("cluster.name")||K.has("elasticsearch")||K.has("event")||K.has("node.id")||K.has("node.name"))) ? parseElasticsearchAudit(obj) : null; /*key*/
    if (esAudit) return esAudit;

    const zscaler = parseZscaler(obj);
    if (zscaler) return zscaler;

    // Mimecast before MessageTrace: Mimecast uses lowercase camelCase sender/recipient + route field
    const mimecast = parseMimecast(obj);
    if (mimecast) return mimecast;

    const msgTrace = parseMessageTrace(obj);
    if (msgTrace) return msgTrace;

    const o365 = ((K.has("Operation")||K.has("UserId")||K.has("Workload"))) && (NG.has(7827314)||NG.has(7303269)||NG.has(7697253)) ? parseOffice365(obj) : null; /*key*/ /*lit:workload,operation,userid*/
    if (o365) return o365;

    const proofpoint = ((K.has("phishScore")||K.has("spamScore")||K.has("threatsInfoMap"))) && (NG.has(7565409)||NG.has(7366761)||NG.has(7628914)) ? parseProofpoint(obj) : null; /*key*/ /*lit:spamscore,phishscore,threatsinfomap*/
    if (proofpoint) return proofpoint;

    const mongodb = ((K.has("atype")||K.has("c")||K.has("param"))&&(K.has("atype")||K.has("param")||K.has("s"))&&(K.has("atype")||K.has("param")||K.has("t"))) ? parseMongoDB(obj) : null; /*key*/
    if (mongodb) return mongodb;

    // Microsoft Entra ID Identity Protection (riskyUsers / riskDetections)
    // MUST come before the plain sign-in parser. The dedicated parser
    // self-skips when the input looks like a regular sign-in (it has
    // appDisplayName + status etc.); without this early dispatch, every
    // riskyUsers / riskDetections shape was being picked up later as a
    // false-positive by SentinelOne Ranger or stayed unmatched.
    const azureRisk = ((K.has("servicePrincipalDisplayName")||K.has("servicePrincipalId")||K.has("userDisplayName")||K.has("userId")||K.has("userPrincipalName"))) ? parseAzureADRiskEventJson(obj) : null; /*key*/
    if (azureRisk) return azureRisk;

    const azureAD = parseAzureADSignIn(obj);
    if (azureAD) return azureAD;

    // A finding delivered through EventBridge arrives wrapped: the finding is in
    // `detail` and the envelope's own `account` and `source` sit on top. Parsed
    // as it came, it fell to the generic reader with the ACCOUNT NUMBER in the
    // user column. EventBridge is how most estates export GuardDuty.
    const gdDoc = obj?.source === "aws.guardduty" && obj.detail && typeof obj.detail === "object" ? obj.detail : obj;
    const guardduty = (NG.has(7633264)||NG.has(7562614)||NG.has(7562610)) ? parseGuardDuty(gdDoc) : null; /*lit:type,severity,service*/
    if (guardduty) return gdDoc === obj ? guardduty : { ...guardduty, rawLine: JSON.stringify(obj) };
      return undefined;
    };
    if (R[2] === 1) { const r = _part02(); if (r !== undefined) return r; }
    const _part03 = (): NormalizedLog | null | undefined => {

    const awsWaf = ((K.has("httpRequest")||K.has("rateBasedRuleList")||K.has("terminatingRuleId")||K.has("terminatingRuleMatchDetails")||K.has("terminatingRuleType")||K.has("webaclId"))&&(K.has("action")||K.has("rateBasedRuleList")||K.has("terminatingRuleId")||K.has("terminatingRuleMatchDetails")||K.has("terminatingRuleType")||K.has("webaclId"))) ? parseAWSWAF(obj) : null; /*key*/
    if (awsWaf) return awsWaf;

    const gworkspace = ((K.has("events")||K.has("id"))&&(K.has("actor")||K.has("id"))) ? parseGoogleWorkspace(obj) : null; /*key*/
    if (gworkspace) return gworkspace;

    const unifi = ((K.has("ap")||K.has("mac")||K.has("site_id")||K.has("subsystem")||K.has("sw"))) ? parseUniFi(obj) : null; /*key*/
    if (unifi) return unifi;

    const imperva = ((K.has("dip")||K.has("sip"))&&(K.has("act")||K.has("alert")||K.has("src"))) && (NG.has(7565923)||NG.has(6384741)||NG.has(6382452)) ? parseImperva(obj) : null; /*key*/ /*lit:src,alert,act*/
    if (imperva) return imperva;

    const akamai = ((K.has("attackData")||K.has("geo")||K.has("httpMessage"))) ? parseAkamai(obj) : null; /*key*/
    if (akamai) return akamai;
      return undefined;
    };
    if (R[3] === 1) { const r = _part03(); if (r !== undefined) return r; }
    const _part04 = (): NormalizedLog | null | undefined => {


    const trendmicro = parseTrendMicro(obj);
    if (trendmicro) return trendmicro;

    const eset = ((K.has("eset_version")||K.has("ipv4")||K.has("occured")||K.has("scanner_id")||K.has("source_uuid")||K.has("threat_handled"))&&(K.has("eset_version")||K.has("scanner_id")||K.has("threat_name"))) ? parseESET(obj) : null; /*key*/
    if (eset) return eset;

    const sophosCentral = ((K.has("endpoint_id")||K.has("severity"))&&(K.has("customer_id")||K.has("endpoint_type")||K.has("sophos_central")||K.has("source")||K.has("type")||K.has("vendor"))) && (NG.has(7562614)||NG.has(6647396)) ? parseSophosCentral(obj) : null; /*key*/ /*lit:severity,endpoint_id*/
    if (sophosCentral) return sophosCentral;

    // OneLogin must be after Suricata's stricter checks — Suricata now requires src_ip/dest_ip/alert/proto
    const onelogin = ((K.has("actor_user_name")||K.has("event_type_id"))) && (NG.has(6649445)||NG.has(6382452)) ? parseOneLogin(obj) : null; /*key*/ /*lit:event_type_id,actor_user_name*/
    if (onelogin) return onelogin;

    // Suricata comes after OneLogin — needs event_type + network context (src_ip/dest_ip)
    const suricata = ((K.has("alert")||K.has("dest_ip")||K.has("flow_id")||K.has("src_ip"))&&K.has("event_type")) && (NG.has(6649445)) ? parseSuricataEVE(obj) : null; /*key*/ /*lit:event_type*/
    if (suricata) return suricata;

    const mcafeeJson = parseMcAfeeJSON(obj);
    if (mcafeeJson) return mcafeeJson;

    const container = parseContainerLog(obj);
    if (container) return container;
      return undefined;
    };
    if (R[4] === 1) { const r = _part04(); if (r !== undefined) return r; }
    const _part05 = (): NormalizedLog | null | undefined => {

    const vault = (K.has("request")) ? parseVaultAudit(obj) : null; /*key*/
    if (vault) return vault;

    // Cisco Umbrella before generic — needs action + domain + identities
    const umbrella = ((K.has("domain")||K.has("identities"))&&K.has("action")) ? parseCiscoUmbrella(obj) : null; /*key*/
    if (umbrella) return umbrella;

    // Cisco AMP — needs event_type + computer.hostname + computer.ip_addresses
    const amp = (K.has("computer")&&K.has("event_type")&&(K.has("event_type")||K.has("file")||K.has("threat_name"))) ? parseCiscoAMP(obj) : null; /*key*/
    if (amp) return amp;

    // Cortex XDR — needs endpoint_id + event_type + actor_process_image_name
    const cortex = (K.has("actor_process_image_name")&&(K.has("actor_process_image_name")||K.has("endpoint_id"))&&(K.has("actor_process_image_name")||K.has("endpoint_name")||K.has("host_name"))) ? parseCortexXDR(obj) : null; /*key*/
    if (cortex) return cortex;

    // Cylance — needs DeviceName + (SHA256 or FilePath)
    const cylance = ((K.has("Device Name")||K.has("DeviceName"))&&(K.has("Classification")||K.has("EventType")||K.has("Message"))) ? parseCylance(obj) : null; /*key*/
    if (cylance) return cylance;

    // Cybereason — needs malopId + suspicion
    const cybereason = ((K.has("investigationId")||K.has("malopId")||K.has("malopType"))&&(K.has("malopType")||K.has("rootCauseElements")||K.has("suspicion"))&&(K.has("investigationId")||K.has("machineName")||K.has("malopId"))) ? parseCybereason(obj) : null; /*key*/
    if (cybereason) return cybereason;

    // Malwarebytes — needs computerName + threatName/actionType
    const malwarebytes = ((K.has("computerName")||K.has("endpoint"))&&(K.has("actionType")||K.has("endpoint")||K.has("threatName"))&&(K.has("actionType")||K.has("detectionType")||K.has("endpoint")||K.has("quarantineStatus"))) ? parseMalwarebytes(obj) : null; /*key*/
    if (malwarebytes) return malwarebytes;

    // Tenable / Nessus — needs pluginID + ip
    const tenable = ((K.has("pluginID")||K.has("pluginId"))&&(K.has("asset")||K.has("ip"))) && (NG.has(7367797)) ? parseTenable(obj) : null; /*key*/ /*lit:pluginid*/
    if (tenable) return tenable;

    // Qualys VMDR — needs QID + Title + IP
    const qualys = (K.has("Title")&&K.has("IP")&&K.has("QID")) ? parseQualys(obj) : null; /*key*/
    if (qualys) return qualys;

    // Rapid7 InsightVM — needs vulnerabilityId + ipAddress
    const rapid7 = (K.has("vulnerabilityId")&&K.has("ipAddress")) ? parseRapid7(obj) : null; /*key*/
    if (rapid7) return rapid7;

    // ExtraHop — needs risk_score + categories + title
    const extrahop = (K.has("categories")&&K.has("risk_score")&&K.has("title")) ? parseExtraHop(obj) : null; /*key*/
    if (extrahop) return extrahop;
      return undefined;
    };
    if (R[5] === 1) { const r = _part05(); if (r !== undefined) return r; }
    const _part06 = (): NormalizedLog | null | undefined => {

    // Akamai ETP JSON — the product had a syslog parser only, so its Security
    // Events API output was unparsed and then mis-claimed by three unrelated
    // parsers in turn as each generic gate ahead of it was tightened.
    const etpJson = parseAkamaiEtpJson(obj);
    if (etpJson) return etpJson;

    // HashiCorp hclog JSON (@level/@message/@timestamp) — Consul, Nomad, Vault
    // and Boundary all emit it, and every one of those parsers reads the TEXT
    // form only, so the family reached the generic handler unparsed.
    const hclog = (K.has("@level")&&K.has("@message")) ? parseHashiCorpHclogJson(obj) : null; /*key*/
    if (hclog) return hclog;

    // Darktrace — needs pbid + score + device
    const darktrace = (K.has("pbid")&&K.has("score")&&K.has("device")) ? parseDarktrace(obj) : null; /*key*/
    if (darktrace) return darktrace;

    // Rapid7 InsightIDR alert — needs a title plus an rrn or alert_type+priority
    const insightIdr = ((K.has("priority")||K.has("rrn"))&&K.has("title")&&(K.has("alert_type")||K.has("rrn"))) ? parseInsightIDRAlert(obj) : null; /*key*/
    if (insightIdr) return insightIdr;

    // Snyk WEBHOOK payload — `{project, newIssues:[{issueData:{…}}]}`, which is
    // what a SIEM actually receives. parseSnyk below handles the flat API issue
    // object (`{id, severity, packageName}`); the two shapes are disjoint.
    const snykIssue = parseSnykIssue(obj);
    if (snykIssue) return snykIssue;

    // 1Password Events API — needs target_user + category, its own pairing
    const onePassword = (K.has("target_user")&&K.has("category")) ? parseOnePasswordEvent(obj) : null; /*key*/
    if (onePassword) return onePassword;

    // LastPass Enterprise report — PascalCase-with-underscore column names
    const lastPass = ((K.has("Time")||K.has("Timestamp"))&&(K.has("IP_Address")||K.has("Username"))&&K.has("Action")) ? parseLastPassReport(obj) : null; /*key*/
    if (lastPass) return lastPass;

    // Auth0 tenant log — needs a known `type` code + date + a client/connection
    const auth0 = (K.has("date")&&(K.has("client_id")||K.has("client_name")||K.has("connection")||K.has("log_id"))&&K.has("type")) ? parseAuth0TenantLog(obj) : null; /*key*/
    if (auth0) return auth0;

    // Netskope CASB — needs app + risk_level_id + type
    const netskope = (K.has("app")&&K.has("type")) ? parseNetskope(obj) : null; /*key*/
    if (netskope) return netskope;

    // GitLab Audit — needs author_name + entity_type + action
    const gitlab = parseGitLabAudit(obj);
    if (gitlab) return gitlab;
      return undefined;
    };
    if (R[6] === 1) { const r = _part06(); if (r !== undefined) return r; }
    const _part07 = (): NormalizedLog | null | undefined => {

    // PingOne audit — needs recordedAt + action.type + actors
    const pingone = (K.has("recordedAt")&&K.has("actors")&&K.has("action")) ? parsePingOneAudit(obj) : null; /*key*/
    if (pingone) return pingone;

    // PingFederate — needs @product + @version + tracking.id
    const pingfed = (K.has("subject")&&K.has("event_type")) ? parsePingFederate(obj) : null; /*key*/
    if (pingfed) return pingfed;

    // JumpCloud — needs id + organization + event_type
    const jumpcloud = (K.has("service")&&(K.has("initiated_by")||K.has("username"))&&K.has("event_type")) ? parseJumpCloud(obj) : null; /*key*/
    if (jumpcloud) return jumpcloud;

    // Azure Firewall — needs category + operationName + properties.destinationIp
    const azfw = (K.has("category")) ? parseAzureFirewall(obj) : null; /*key*/
    if (azfw) return azfw;

    // Prisma Cloud — needs id + policy.policyType + alert.status
    const prisma = ((K.has("alertRuleId")||K.has("resourceType"))&&K.has("accountId")&&K.has("status")) && (NG.has(6384741)||NG.has(7497075)) ? parsePrismaCloud(obj) : null; /*key*/ /*lit:alertruleid,resourcetype*/
    if (prisma) return prisma;

    // Dragos OT — needs id + artifact.type + activity.type
    const dragos = (K.has("alert")&&K.has("asset")) ? parseDragos(obj) : null; /*key*/
    if (dragos) return dragos;

    // Claroty OT — needs id + protocol + site_id
    const claroty = (K.has("description")&&(K.has("dst_ip")||K.has("src_ip"))&&K.has("type")) ? parseClaroty(obj) : null; /*key*/
    if (claroty) return claroty;

    // Nozomi Networks — needs id + risk_score + network_name
    const nozomi = ((K.has("dst")||K.has("src"))&&K.has("name")&&(K.has("protocol")||K.has("severity"))) ? parseNozomi(obj) : null; /*key*/
    if (nozomi) return nozomi;

    // GitHub Enterprise Audit Log — needs action + actor + (repo or org)
    const ghEnterprise = ((K.has("@timestamp")||K.has("actor_ip"))&&(K.has("business")||K.has("org")||K.has("repo"))&&K.has("actor")) ? parseGitHubAudit(obj) : null; /*key*/
    if (ghEnterprise) return ghEnterprise;

    // Azure DevOps — needs actorDisplayName + category + operationType
    const azDevOps = (K.has("actorDisplayName")&&(K.has("actionId")||K.has("operationType"))&&(K.has("actorUPN")||K.has("ipAddress"))) ? parseAzureDevOps(obj) : null; /*key*/
    if (azDevOps) return azDevOps;

    // Microsoft Intune MDM — needs auditEventType + activityResult
    const intune = (K.has("activityResult")&&K.has("auditEventType")&&(K.has("actorUserId")||K.has("actorUserPrincipalName"))) ? parseMicrosoftIntune(obj) : null; /*key*/
    if (intune) return intune;

    // Jamf Pro — needs component + action + (computer or device)
    const jamf = (K.has("component")&&(K.has("computer")||K.has("device")||K.has("username"))&&K.has("action")) ? parseJamf(obj) : null; /*key*/
    if (jamf) return jamf;

    // Kong Gateway — needs request.url + response.status + service.name
    const kong = (K.has("response")&&K.has("request")&&(K.has("route")||K.has("service"))) ? parseKongGateway(obj) : null; /*key*/
    if (kong) return kong;
      return undefined;
    };
    if (R[7] === 1) { const r = _part07(); if (r !== undefined) return r; }
    const _part08 = (): NormalizedLog | null | undefined => {

    // AWS Security Hub — needs SchemaVersion=2018-10-08 + Title
    // …which EventBridge delivers wrapped: {source:"aws.securityhub", detail:{findings:[…]}}.
    const awsSecHub = parseAWSSecurityHub(obj?.source === "aws.securityhub" && obj.detail?.findings?.[0] && typeof obj.detail.findings[0] === "object" ? obj.detail.findings[0] : obj);
    if (awsSecHub) return awsSecHub;

    // GCP Security Command Center — needs category + state + name with "findings"
    const gcpScc = (K.has("state")&&K.has("category")&&K.has("name")) ? parseGCPSCC(obj) : null; /*key*/
    if (gcpScc) return gcpScc;

    // Bitdefender GravityZone — needs computer_name + module (AV/EDR)
    const bitdefender = (K.has("computer_name")&&K.has("module")) ? parseBitdefender(obj) : null; /*key*/
    if (bitdefender) return bitdefender;

    // Vectra AI NDR — needs threat + certainty + (src_ip or host_ip)
    const vectra = (K.has("certainty")&&K.has("threat")&&(K.has("dst_ip")||K.has("host_ip")||K.has("src_host")||K.has("src_ip"))) ? parseVectra(obj) : null; /*key*/
    if (vectra) return vectra;

    // Lacework CSPM — needs ALERT_ID + ALERT_TYPE + SEVERITY
    const lacework = (K.has("ALERT_TYPE")&&K.has("ALERT_ID")&&K.has("SEVERITY")) ? parseLacework(obj) : null; /*key*/
    if (lacework) return lacework;

    // Aqua Security — needs vulnerability_id+severity+image OR type=alert+container_id
    const aqua = parseAqua(obj);
    if (aqua) return aqua;
      return undefined;
    };
    if (R[8] === 1) { const r = _part08(); if (r !== undefined) return r; }
    const _part09 = (): NormalizedLog | null | undefined => {

    // Snyk — needs id starting with SNYK- + severity + packageName
    const snyk = (K.has("packageName")&&K.has("id")&&K.has("severity")) ? parseSnyk(obj) : null; /*key*/
    if (snyk) return snyk;

    // Tanium — needs computer_name + event_type + (intel_type or finding_type)
    const tanium = (K.has("computer_name")&&(K.has("event_category")||K.has("finding_type")||K.has("intel_type"))&&K.has("event_type")) ? parseTanium(obj) : null; /*key*/
    if (tanium) return tanium;

    // Illumio microsegmentation — needs pce_fqdn + event_type
    const illumio = ((K.has("href")||K.has("pce_fqdn"))&&K.has("event_type")) ? parseIllumio(obj) : null; /*key*/
    if (illumio) return illumio;

    // SailPoint IdentityNow — needs action + created + target.name or actor.name
    const sailpoint = (K.has("created")&&(K.has("actor")||K.has("target"))&&K.has("action")) ? parseSailPoint(obj) : null; /*key*/
    if (sailpoint) return sailpoint;

    // Corelight NDR — needs _path + uid + _system_name (Zeek-derived)
    const corelight = (K.has("_path")&&K.has("uid")&&(K.has("_path")||K.has("_system_name"))) ? parseCorelight(obj) : null; /*key*/
    if (corelight) return corelight;

    // Secureworks Taegis XDR — needs alert_type + sensor_types[]
    const secureworks = (K.has("sensor_types")&&K.has("alert_type")) ? parseSecureworks(obj) : null; /*key*/
    if (secureworks) return secureworks;

    // Exabeam UEBA — needs eventType + riskScore + (sessionId or user)
    const exabeam = (K.has("riskScore")&&K.has("eventType")&&(K.has("sessionId")||K.has("user"))) ? parseExabeam(obj) : null; /*key*/
    if (exabeam) return exabeam;

    // Stamus Networks IDS — needs alert.signature + event_type=alert + src_ip
    const stamus = ((K.has("dest_ip")||K.has("proto"))&&K.has("alert")&&K.has("src_ip")) ? parseStamus(obj) : null; /*key*/
    if (stamus) return stamus;

    // Falco JSON — needs rule + priority + output + (output_fields or time)
    const falcoJson = (K.has("output")&&(K.has("output_fields")||K.has("time"))&&K.has("priority")) ? parseFalcoJson(obj) : null; /*key*/
    if (falcoJson) return falcoJson;

    // Sysdig Secure — needs policyName + severity + (containerId or hostName)
    const sysdig = ((K.has("containerId")||K.has("hostName"))&&K.has("policyName")&&K.has("severity")) ? parseSysdig(obj) : null; /*key*/
    if (sysdig) return sysdig;

    // Twistlock / Prisma Cloud Compute — needs category + attackTechniques[]
    const twistlock = (K.has("attackTechniques")&&K.has("category")) ? parseTwistlock(obj) : null; /*key*/
    if (twistlock) return twistlock;
      return undefined;
    };
    if (R[9] === 1) { const r = _part09(); if (r !== undefined) return r; }
    const _part10 = (): NormalizedLog | null | undefined => {

    // OPA / Gatekeeper policy — needs decision_id+input+result OR violatingResource+constraint
    const opa = parseOPAGatekeeper(obj);
    if (opa) return opa;
      return undefined;
    };
    if (R[10] === 1) { const r = _part10(); if (r !== undefined) return r; }
    const _part11 = (): NormalizedLog | null | undefined => {

    // Salesforce Event Monitoring — needs EVENT_TYPE + USER_ID + CLIENT_IP
    const salesforce = (K.has("USER_ID")&&(K.has("CLIENT_IP")||K.has("SESSION_KEY"))&&K.has("EVENT_TYPE")) ? parseSalesforce(obj) : null; /*key*/
    if (salesforce) return salesforce;

    // IBM QRadar offense — needs offense_id + description + severity
    const qradar = (K.has("offense_id")&&K.has("description")&&(K.has("magnitude")||K.has("severity"))) ? parseQRadar(obj) : null; /*key*/
    if (qradar) return qradar;

    // Securonix UEBA — needs policyname + riskscore + resourceusername
    const securonix = (K.has("policyname")&&K.has("riskscore")&&(K.has("resourceusername")||K.has("userid"))) ? parseSecuronix(obj) : null; /*key*/
    if (securonix) return securonix;

    // Snowflake security logs — needs USER_NAME + EVENT_TYPE + IS_SUCCESS
    const snowflake = (K.has("USER_NAME")&&(K.has("DIRECT_OBJECTS_ACCESSED")||K.has("IS_SUCCESS"))&&K.has("EVENT_TYPE")) ? parseSnowflake(obj) : null; /*key*/
    if (snowflake) return snowflake;

    // MISP threat intel — needs Event.id + Event.info + Event.threat_level_id
    const misp = (K.has("Event")) ? parseMISP(obj) : null; /*key*/
    if (misp) return misp;

    // Teleport JSON — needs event + user + (addr.remote or server_id or namespace)
    const teleportJson = ((K.has("addr.remote")||K.has("namespace")||K.has("server_hostname")||K.has("server_id"))&&K.has("user")&&K.has("event")) ? parseTeleportJson(obj) : null; /*key*/
    if (teleportJson) return teleportJson;

    // Osquery JSON diff — needs name + action=added|removed + hostIdentifier
    const osqueryJson = (K.has("hostIdentifier")&&K.has("name")&&K.has("action")) ? parseOsqueryJson(obj) : null; /*key*/
    if (osqueryJson) return osqueryJson;

    // Carbon Black Cloud — needs device_name + type + (threat_id or alert_id)
    const cbCloud = (K.has("device_name")&&(K.has("alert_id")||K.has("policy_name")||K.has("threat_id"))&&K.has("type")) ? parseCarbonBlackCloud(obj) : null; /*key*/
    if (cbCloud) return cbCloud;

    // Rapid7 InsightIDR alerts — needs title + priority + investigation
    const insightIDR = ((K.has("alert_sources")||K.has("investigation"))&&K.has("priority")&&K.has("title")) ? parseInsightIDR(obj) : null; /*key*/
    if (insightIDR) return insightIDR;

    // StrongDM — needs datasource_name + actor.email
    const strongdm = (K.has("datasource_name")&&K.has("actor")&&(K.has("query_category")||K.has("type"))) ? parseStrongDM(obj) : null; /*key*/
    if (strongdm) return strongdm;

    // Terraform Cloud audit — needs type=audit_trail_event + attributes.actor
    const terraform = ((K.has("attributes")||K.has("auth"))&&(K.has("attributes")||K.has("resource"))&&(K.has("attributes")||K.has("auth")||K.has("type"))) && (NG.has(6387044)||NG.has(6386804)) ? parseTerraformCloud(obj) : null; /*key*/ /*lit:audit_trail_event,attributes*/
    if (terraform) return terraform;

    // Sumo Logic alert — needs AlertName + ResultCount + AlertCondition
    const sumo = (K.has("ResultCount")&&(K.has("AlertCondition")||K.has("MonitorType"))&&K.has("AlertName")) ? parseSumoLogic(obj) : null; /*key*/
    if (sumo) return sumo;

    // Huntress MDR — needs headline + account_name + severity
    const huntress = (K.has("account_name")&&K.has("headline")&&(K.has("organization_name")||K.has("severity")||K.has("status"))) ? parseHuntress(obj) : null; /*key*/
    if (huntress) return huntress;

    // Wiz CSPM — needs severity + status=OPEN|RESOLVED + resource + (type or control.name)
    const wiz = (K.has("resource")&&K.has("status")&&(K.has("control")||K.has("type"))) ? parseWiz(obj) : null; /*key*/
    if (wiz) return wiz;

    // Orca Security — needs state.alert_severity + asset + (subject or title)
    const orca = (K.has("asset")&&K.has("state")&&(K.has("model")||K.has("subject")||K.has("title"))) ? parseOrca(obj) : null; /*key*/
    if (orca) return orca;

    // Slack Enterprise Audit — needs action + actor.user.email + entity.type
    const slack = ((K.has("context")||K.has("entity"))&&K.has("actor")&&K.has("action")) ? parseSlackAudit(obj) : null; /*key*/
    if (slack) return slack;

    // Box Events — needs type=event + event_type + created_by.login
    const box = ((K.has("created_by")||K.has("ip_address"))&&K.has("event_type")&&K.has("type")) ? parseBoxEvents(obj) : null; /*key*/
    if (box) return box;

    // Kubernetes Audit Log — needs kind=Event + apiVersion=audit.k8s.io + verb + user
    const k8sAudit = (K.has("apiVersion")&&K.has("verb")&&K.has("kind")) && (NG.has(6649445)) ? parseK8sAudit(obj) : null; /*key*/ /*lit:event*/
    if (k8sAudit) return k8sAudit;

    // Microsoft Defender for Identity — needs Category + ExternalId + Severity + Entities
    const mdi = (K.has("Category")&&K.has("ExternalId")&&(K.has("DetectionTime")||K.has("Entities"))) ? parseDefenderIdentity(obj) : null; /*key*/
    if (mdi) return mdi;

    // Azure Sentinel incidents — needs properties.severity + properties.title + properties.incidentNumber
    const sentinel = (K.has("properties")) ? parseAzureSentinel(obj) : null; /*key*/
    if (sentinel) return sentinel;

    // Zscaler Private Access (ZPA) — needs SessionStatus + User + AppName + ClientPublicIp
    const zpa = (K.has("AppName")&&K.has("SessionStatus")&&(K.has("ClientPublicIp")||K.has("ZENCountry"))) ? parseZscalerZPA(obj) : null; /*key*/
    if (zpa) return zpa;

    // Cortex XSOAR / Demisto JSON — needs Type=playbook|task|incident + Status
    const xsoarJson = ((K.has("ID")||K.has("Labels"))&&K.has("Status")&&K.has("Type")) ? parseXSOARJson(obj) : null; /*key*/
    if (xsoarJson) return xsoarJson;

    // PingOne JSON — needs type + actors + id + createdAt
    const pingOneJson = (K.has("createdAt")&&K.has("actors")&&K.has("id")) ? parsePingOneJson(obj) : null; /*key*/
    if (pingOneJson) return pingOneJson;

    // Rubrik CDM — needs objectType + eventType + status + (eventId or objectName)
    const rubrik = (K.has("objectType")&&(K.has("eventId")||K.has("jobId")||K.has("objectName"))&&K.has("eventType")) ? parseRubrik(obj) : null; /*key*/
    if (rubrik) return rubrik;

    // Netflow enriched JSON — needs src_addr + dst_addr + proto + (bytes or packets)
    const netflowJson = (K.has("dst_addr")&&(K.has("bytes")||K.has("in_bytes")||K.has("packets"))&&(K.has("direction")||K.has("dst_port")||K.has("src_port"))) ? parseNetflowJson(obj) : null; /*key*/
    if (netflowJson) return netflowJson;

    // Cisco ThousandEyes — needs alertName + severity + type + (permalink or testId)
    const thousandEyes = ((K.has("agents")||K.has("monitors")||K.has("permalink")||K.has("testId")||K.has("thousandeyes"))&&(K.has("alertName")||K.has("ruleName"))&&(K.has("alertType")||K.has("type"))) ? parseThousandEyes(obj) : null; /*key*/
    if (thousandEyes) return thousandEyes;

    // AppDynamics APM — needs eventType + application + severity + (tier or node)
    const appDynamics = ((K.has("accountName")||K.has("node")||K.has("tier"))&&K.has("application")&&K.has("eventType")) ? parseAppDynamics(obj) : null; /*key*/
    if (appDynamics) return appDynamics;

    // New Relic APM/observability — needs appName + eventType + accountId
    const newRelic = (K.has("appName")&&(K.has("accountId")||K.has("appId"))&&K.has("eventType")) ? parseNewRelic(obj) : null; /*key*/
    if (newRelic) return newRelic;

    // Datadog security signals — needs attributes.title + attributes.severity + attributes.rule
    const datadog = (K.has("attributes")&&K.has("type")) ? parseDatadog(obj) : null; /*key*/
    if (datadog) return datadog;

    // Splunk HEC JSON — needs sourcetype + host + event (object or string)
    const splunkHEC = (K.has("sourcetype")&&K.has("host")&&K.has("event")) ? parseSplunkHEC(obj) : null; /*key*/
    if (splunkHEC) return splunkHEC;
      return undefined;
    };
    if (R[11] === 1) { const r = _part11(); if (r !== undefined) return r; }
    const _part12 = (): NormalizedLog | null | undefined => {

    // PagerDuty webhook — needs incident.id + incident.urgency + event
    const pagerduty = parsePagerDuty(obj);
    if (pagerduty) return pagerduty;

    // Atlassian Jira/Confluence audit — needs type + affectedObject + author
    const atlassian = parseAtlassian(obj);
    if (atlassian) return atlassian;
      return undefined;
    };
    if (R[12] === 1) { const r = _part12(); if (r !== undefined) return r; }
    const _part13 = (): NormalizedLog | null | undefined => {

    // Workday HCM — needs signon.sysAccount + signon.networkAddress
    const workday = ((K.has("SignOn")||K.has("signon"))) ? parseWorkday(obj) : null; /*key*/
    if (workday) return workday;

    // ServiceNow — needs number=INC*/CHG*/PRB* + category + severity
    const servicenow = (K.has("number")&&K.has("category")&&K.has("severity")) ? parseServiceNow(obj) : null; /*key*/
    if (servicenow) return servicenow;

    // Cisco SecureX / XDR — needs observable + disposition + type=judgement|verdict
    const securex = (K.has("observable")&&K.has("disposition")&&K.has("type")) ? parseCiscoSecureX(obj) : null; /*key*/
    if (securex) return securex;

    // Cato Networks SASE JSON — needs event_type + account_id + (src_ip or dst_ip)
    const catoJson = (K.has("account_id")&&(K.has("dst_ip")||K.has("src_ip")||K.has("user_name"))&&K.has("event_type")) ? parseCatoJson(obj) : null; /*key*/
    if (catoJson) return catoJson;

    // Nutanix Prism JSON — needs operationType + entityType + clusterUuid
    const nutanixJson = (K.has("clusterUuid")&&K.has("entityType")&&K.has("operationType")) ? parseNutanixJson(obj) : null; /*key*/
    if (nutanixJson) return nutanixJson;

    // Google Chronicle detection — needs detection.ruleName + type=RULE_DETECTION
    const chronicle = (K.has("detection")&&K.has("type")) ? parseChronicle(obj) : null; /*key*/
    if (chronicle) return chronicle;

    // Tenable.io cloud API — needs plugin.name + severity + asset.ipv4
    const tenableCloud = (K.has("plugin")&&K.has("asset")&&K.has("severity")) ? parseTenableCloud(obj) : null; /*key*/
    if (tenableCloud) return tenableCloud;

    // Cribl log pipeline — needs channel=cribl or cribl_host + message
    const cribl = ((K.has("channel")||K.has("cribl_host"))&&(K.has("message")||K.has("msg"))) && (NG.has(6517353)) ? parseCribl(obj) : null; /*key*/ /*lit:cribl,cribl_host*/
    if (cribl) return cribl;

    // Elastic Security alerts — needs kibana.alert.rule.name + kibana.alert.severity
    const elasticSecurity = ((K.has("kibana.alert.status")||K.has("signal.status"))&&(K.has("kibana.alert.rule.name")||K.has("signal.rule.name"))&&(K.has("kibana.alert.severity")||K.has("signal.rule.severity"))) ? parseElasticSecurity(obj) : null; /*key*/
    if (elasticSecurity) return elasticSecurity;

    // Elastic Common Schema generic event — needs @timestamp + event.category +
    // (nested source / destination / host / network object).
    const elasticEcs = (K.has("@timestamp")&&K.has("event")&&(K.has("destination")||K.has("host")||K.has("network")||K.has("source")||K.has("user"))) ? parseElasticECS(obj) : null; /*key*/
    if (elasticEcs) return elasticEcs;

    // Abnormal Security BEC/email — needs threatId + attackType + severity
    const abnormal = (K.has("threatId")&&K.has("attackType")) ? parseAbnormalSecurity(obj) : null; /*key*/
    if (abnormal) return abnormal;
      return undefined;
    };
    if (R[13] === 1) { const r = _part13(); if (r !== undefined) return r; }
    const _part14 = (): NormalizedLog | null | undefined => {

    // Area 1 / Cloudflare Email Security — needs alert.type=BEC|PHISHING + score + sender
    const area1 = parseArea1(obj);
    if (area1) return area1;

    // Microsoft Teams compliance — needs Workload=MicrosoftTeams + Operation + UserId
    const msTeams = (K.has("Workload")&&K.has("UserId")&&K.has("Operation")) && (NG.has(7170403)) ? parseMSTeams(obj) : null; /*key*/ /*lit:microsoftteams*/
    if (msTeams) return msTeams;

    // Google Drive audit — needs kind=admin#reports#activity + actor.email + drive in applicationName
    const googleDrive = (K.has("events")&&K.has("kind")&&K.has("actor")) && (NG.has(7039342)) ? parseGoogleDrive(obj) : null; /*key*/ /*lit:kind*/
    if (googleDrive) return googleDrive;

    // Dropbox Business — needs events[].event_type.description + events[].actor
    const dropbox = parseDropbox(obj);
    if (dropbox) return dropbox;
      return undefined;
    };
    if (R[14] === 1) { const r = _part14(); if (r !== undefined) return r; }
    const _part15 = (): NormalizedLog | null | undefined => {

    // Cisco Webex JSON — needs actorEmail + eventType + orgId
    const webexJson = (K.has("actorEmail")&&(K.has("actorId")||K.has("targetType"))&&(K.has("actorOrgId")||K.has("orgId"))) ? parseCiscoWebexJson(obj) : null; /*key*/
    if (webexJson) return webexJson;

    // Okta v2 system log — needs eventType + actor.alternateId + client.ipAddress + uuid + published
    const oktaV2 = (K.has("uuid")&&K.has("client")&&K.has("published")) ? parseOktaV2(obj) : null; /*key*/
    if (oktaV2) return oktaV2;

    // Proofpoint TAP — needs GUID + classification + recipients[] + severity
    const proofpointTAP = (K.has("GUID")&&K.has("recipients")&&K.has("classification")) ? parseProofpointTAP(obj) : null; /*key*/
    if (proofpointTAP) return proofpointTAP;

    // Mimecast JSON SIEM — needs type=MTA|AV|SPAM + senderAddress + recipientAddress
    const mimecastJson = (K.has("recipientAddress")&&K.has("senderAddress")&&K.has("type")) ? parseMimecastJson(obj) : null; /*key*/
    if (mimecastJson) return mimecastJson;

    // Juniper Mist JSON — needs type + site_name + mac + (ap or site_id)
    const juniperMistJson = (K.has("site_name")&&K.has("mac")&&(K.has("ap")||K.has("site_id")||K.has("timestamp"))) ? parseJuniperMistJson(obj) : null; /*key*/
    if (juniperMistJson) return juniperMistJson;

    // Forescout JSON — needs ip + policy_name + action + (host_name or mac_address)
    const forescoutJson = ((K.has("host_name")||K.has("mac_address"))&&K.has("ip")&&K.has("policy_name")) ? parseForescoutJson(obj) : null; /*key*/
    if (forescoutJson) return forescoutJson;
      return undefined;
    };
    if (R[15] === 1) { const r = _part15(); if (r !== undefined) return r; }
    const _part16 = (): NormalizedLog | null | undefined => {

    // Tines SOAR — needs type=story_run + status + story_name
    const tines = parseTines(obj);
    if (tines) return tines;
      return undefined;
    };
    if (R[16] === 1) { const r = _part16(); if (r !== undefined) return r; }
    const _part17 = (): NormalizedLog | null | undefined => {

    // Swimlane SOAR — needs applicationId + status + type=case|record|action
    const swimlane = ((K.has("createdByUser")||K.has("modifiedByUser"))&&K.has("applicationId")&&K.has("status")) ? parseSwimlaneSoar(obj) : null; /*key*/
    if (swimlane) return swimlane;

    // Global Protect JSON — needs type=globalprotect + user + srcip
    const gpJson = (K.has("srcip")&&(K.has("description")||K.has("stage"))&&K.has("user")) && (NG.has(6777967)) ? parseGlobalProtectJson(obj) : null; /*key*/ /*lit:globalprotect*/
    if (gpJson) return gpJson;

    // CrowdStrike Humio / LogScale — needs @type=Alert|Detection + @timestamp + rule
    const humio = (K.has("@type")&&K.has("@timestamp")&&(K.has("name")||K.has("query")||K.has("rule"))) ? parseHumio(obj) : null; /*key*/
    if (humio) return humio;

    // Obsidian Security SSPM — needs type=threat|policy|anomaly + app + user.email
    const obsidian = (K.has("app")&&K.has("user")&&K.has("type")) ? parseObsidian(obj) : null; /*key*/
    if (obsidian) return obsidian;

    // ── Batch 161 JSON parsers — Akamai, Fastly WAF, AWS CloudFront, Azure CDN, Imperva CDN
    const b161fastlyWafJ = ((L.has("attack")||L.has("request_type")||L.has("signal")||L.has("waf"))&&(L.has("fastly")||L.has("source")||L.has("vendor"))) ? parseFastlyWafJson(line) : null; /*key*/ if (b161fastlyWafJ) return b161fastlyWafJ;
    const b161cloudFrontJ = ((L.has("cloudfront")||L.has("source")||L.has("vendor"))) ? parseCloudFrontJsonB161(line) : null; /*key*/ if (b161cloudFrontJ) return b161cloudFrontJ;
    const b161azureCdnJ = ((L.has("azure_cdn")||L.has("source")||L.has("vendor"))) ? parseAzureCdnJson(line) : null; /*key*/ if (b161azureCdnJ) return b161azureCdnJ;
    const b161impervaCdnJ = ((L.has("imperva")||L.has("source")||L.has("vendor"))) ? parseImpervaCdnJson(line) : null; /*key*/ if (b161impervaCdnJ) return b161impervaCdnJ;

    // ── Batch 162 JSON parsers — Sqreen, Contrast Security, Datadog ASM, Signal Sciences, Jscrambler
    const b162sqreenJ = ((L.has("source")||L.has("sqreen")||L.has("vendor"))) ? parseSqreenJson(line) : null; /*key*/ if (b162sqreenJ) return b162sqreenJ;
    const b162contrastSecJ = ((L.has("contrast")||L.has("source")||L.has("vendor"))) ? parseContrastSecJson(line) : null; /*key*/ if (b162contrastSecJ) return b162contrastSecJ;
    const b162datadogAsmJ = ((L.has("appsec")||L.has("asm")||L.has("attack_type")||L.has("waf"))&&(L.has("datadog")||L.has("source")||L.has("vendor"))) ? parseDatadogAsmJson(line) : null; /*key*/ if (b162datadogAsmJ) return b162datadogAsmJ;
    const b162signalSciJ = ((L.has("sigsci")||L.has("source")||L.has("vendor"))) ? parseSignalSciJson(line) : null; /*key*/ if (b162signalSciJ) return b162signalSciJ;
    const b162jscramblerJ = ((L.has("jscrambler")||L.has("source")||L.has("vendor"))) ? parseJscramblerJson(line) : null; /*key*/ if (b162jscramblerJ) return b162jscramblerJ;

    // ── Batch 163 JSON parsers — Menlo Security, Authentic8, Garrison, Ericom Shield, Symantec RBI
    const b163menloJ = ((L.has("menlo")||L.has("source")||L.has("vendor"))) ? parseMenloJson(line) : null; /*key*/ if (b163menloJ) return b163menloJ;
    const b163authentic8J = ((L.has("authentic8")||L.has("source")||L.has("vendor"))) ? parseAuthentic8Json(line) : null; /*key*/ if (b163authentic8J) return b163authentic8J;
    const b163garrisonJ = ((L.has("garrison")||L.has("source")||L.has("vendor"))) ? parseGarrisonJson(line) : null; /*key*/ if (b163garrisonJ) return b163garrisonJ;
    const b163ericomJ = ((L.has("ericom")||L.has("source")||L.has("vendor"))) ? parseEricomJson(line) : null; /*key*/ if (b163ericomJ) return b163ericomJ;
    const b163symantecRbiJ = ((L.has("browser_isolation")||L.has("isolation")||L.has("rbi"))&&(L.has("source")||L.has("symantec")||L.has("vendor"))) ? parseSymantecRbiJson(line) : null; /*key*/ if (b163symantecRbiJ) return b163symantecRbiJ;

    // ── Batch 164 JSON parsers — Protect AI, HiddenLayer, Robust Intelligence, CalypsoAI, ModelScan
    const b164protectAiJ = ((L.has("protect_ai")||L.has("source")||L.has("vendor"))) ? parseProtectAiJson(line) : null; /*key*/ if (b164protectAiJ) return b164protectAiJ;
    const b164hiddenLayerJ = ((L.has("hiddenlayer")||L.has("source")||L.has("vendor"))) ? parseHiddenLayerJson(line) : null; /*key*/ if (b164hiddenLayerJ) return b164hiddenLayerJ;
    const b164robustIntelJ = ((L.has("robust_intelligence")||L.has("source")||L.has("vendor"))) ? parseRobustIntelJson(line) : null; /*key*/ if (b164robustIntelJ) return b164robustIntelJ;
    const b164calypsoAiJ = ((L.has("calypsoai")||L.has("source")||L.has("vendor"))) ? parseCalypsoAiJson(line) : null; /*key*/ if (b164calypsoAiJ) return b164calypsoAiJ;
    const b164modelScanJ = ((L.has("modelscan")||L.has("source")||L.has("vendor"))) ? parseModelScanJson(line) : null; /*key*/ if (b164modelScanJ) return b164modelScanJ;

    // ── Batch 166 JSON parsers — Snyk IaC, Checkov, KICS, Terrascan, tfsec
    const b166snykIacJ = ((L.has("snyk_iac")||L.has("source")||L.has("template")||L.has("type"))&&(L.has("snyk_iac")||L.has("source")||L.has("vendor"))) ? parseSnykIacJson(line) : null; /*key*/ if (b166snykIacJ) return b166snykIacJ;
      return undefined;
    };
    if (R[17] === 1) { const r = _part17(); if (r !== undefined) return r; }
    const _part18 = (): NormalizedLog | null | undefined => {
    const b166checkovJ = parseCheckovB166Json(line); if (b166checkovJ) return b166checkovJ;
      return undefined;
    };
    if (R[18] === 1) { const r = _part18(); if (r !== undefined) return r; }
    const _part19 = (): NormalizedLog | null | undefined => {
    const b166kicsJ = ((L.has("kics")||L.has("query_id")||L.has("source"))&&(L.has("category")||L.has("kics")||L.has("platform")||L.has("query_name")||L.has("query_url")||L.has("source"))) ? parseKicsJson(line) : null; /*key*/ if (b166kicsJ) return b166kicsJ;
    const b166terrascanJ = ((L.has("rule_name")||L.has("source")||L.has("terrascan"))&&(L.has("file")||L.has("resource_name")||L.has("resource_type")||L.has("rule_id")||L.has("source")||L.has("terrascan"))) ? parseTerrascanB166Json(line) : null; /*key*/ if (b166terrascanJ) return b166terrascanJ;
    const b166tfsecJ = ((L.has("rule_id")||L.has("source")||L.has("tfsec"))&&(L.has("location")||L.has("long_id")||L.has("resource")||L.has("short_code")||L.has("source")||L.has("tfsec"))) ? parseTfsecB166Json(line) : null; /*key*/ if (b166tfsecJ) return b166tfsecJ;

    // ── Batch 167 JSON parsers — Tracee, Tetragon, KubeArmor extended, Sysdig Secure, Falcosidekick
    const b167traceeJ = ((L.has("containerName")||L.has("eventId")||L.has("processName")||L.has("source")||L.has("tracee"))&&(L.has("containerName")||L.has("eventId")||L.has("kubernetes")||L.has("processName")||L.has("source")||L.has("tracee"))) ? parseTraceeB167Json(line) : null; /*key*/ if (b167traceeJ) return b167traceeJ;
    const b167tetragonJ = ((L.has("process_exec")||L.has("source")||L.has("tetragon"))) ? parseTetragonB167Json(line) : null; /*key*/ if (b167tetragonJ) return b167tetragonJ;
    const b167kubeArmorExtJ = ((L.has("action")||L.has("kubearmor_ext")||L.has("source"))&&(L.has("kubearmor_ext")||L.has("source")||L.has("vendor"))) ? parseKubeArmorExtJson(line) : null; /*key*/ if (b167kubeArmorExtJ) return b167kubeArmorExtJ;
    const b167sysdigSecureJ = ((L.has("policy")||L.has("source")||L.has("sysdig_secure"))&&(L.has("source")||L.has("sysdig_secure")||L.has("vendor"))) ? parseSysdigSecureB167Json(line) : null; /*key*/ if (b167sysdigSecureJ) return b167sysdigSecureJ;
    const b167falcosidekickJ = ((L.has("falcosidekick")||L.has("output_fields")||L.has("source"))&&(L.has("falcosidekick")||L.has("output")||L.has("priority")||L.has("rule")||L.has("source"))) ? parseFalcosidekickJson(line) : null; /*key*/ if (b167falcosidekickJ) return b167falcosidekickJ;

    // ── Batch 168 JSON parsers — CyberArk PSM, BeyondTrust PSM, Wallix Session Mgr, Centrify, SSH Bastion
    const b168cyberArkPsmJ = ((L.has("cyberark_psm")||L.has("session_id"))&&(L.has("cyberark_psm")||L.has("vendor"))) ? parseCyberArkPsmJson(line) : null; /*key*/ if (b168cyberArkPsmJ) return b168cyberArkPsmJ;
    const b168beyondTrustPsmJ = ((L.has("beyondtrust_psm")||L.has("session_id"))&&(L.has("beyondtrust_psm")||L.has("vendor"))) ? parseBeyondTrustPsmJson(line) : null; /*key*/ if (b168beyondTrustPsmJ) return b168beyondTrustPsmJ;
    const b168wallixSessionJ = ((L.has("session_id")||L.has("wallix_session"))&&(L.has("vendor")||L.has("wallix_session"))) ? parseWallixSessionJson(line) : null; /*key*/ if (b168wallixSessionJ) return b168wallixSessionJ;
    const b168centrifyJ = ((L.has("centrify")||L.has("source"))) ? parseCentrifyJson(line) : null; /*key*/ if (b168centrifyJ) return b168centrifyJ;
    const b168sshBastionJ = ((L.has("session_id")||L.has("source")||L.has("ssh_bastion"))&&(L.has("source")||L.has("ssh_bastion")||L.has("vendor"))) ? parseSshBastionJson(line) : null; /*key*/ if (b168sshBastionJ) return b168sshBastionJ;

    // ── Batch 169 JSON parsers — Corelight extended, ExtraHop extended, Gigamon, Plixer Scrutinizer, NetFlow
    const b169corelight2J = ((L.has("corelight_ext")||L.has("sensor")||L.has("source"))&&(L.has("corelight_ext")||L.has("source")||L.has("vendor"))) ? parseCorelight2Json(line) : null; /*key*/ if (b169corelight2J) return b169corelight2J;
    const b169extraHopExtJ = ((L.has("detection")||L.has("extrahop_ext")||L.has("source"))&&(L.has("extrahop_ext")||L.has("source")||L.has("vendor"))) ? parseExtraHopExtJson(line) : null; /*key*/ if (b169extraHopExtJ) return b169extraHopExtJ;
    const b169gigamonJ = ((L.has("gigamon")||L.has("source"))) ? parseGigamonJson(line) : null; /*key*/ if (b169gigamonJ) return b169gigamonJ;
    const b169scrutinizerJ = ((L.has("scrutinizer")||L.has("source"))) ? parseScrutinizerJson(line) : null; /*key*/ if (b169scrutinizerJ) return b169scrutinizerJ;
    const b169netflowJ = ((L.has("flow_records")||L.has("netflow")||L.has("source"))) ? parseNetflowB169Json(line) : null; /*key*/ if (b169netflowJ) return b169netflowJ;

    // ── Batch 171 JSON parsers — Tines extended, Torq extended, Swimlane extended, Shuffle extended, D3 Security
    const b171tinesExtJ = ((L.has("source")||L.has("tines"))) ? parseTinesExtJson(line) : null; /*key*/ if (b171tinesExtJ) return b171tinesExtJ;
    const b171torqExtJ = ((L.has("source")||L.has("torq"))) ? parseTorqExtJson(line) : null; /*key*/ if (b171torqExtJ) return b171torqExtJ;
    const b171swimlaneJ = ((L.has("source")||L.has("swimlane"))) ? parseSwimlaneSyslogJson(line) : null; /*key*/ if (b171swimlaneJ) return b171swimlaneJ;
    const b171shuffleJ = ((L.has("shuffle")||L.has("source"))) ? parseShuffleJson(line) : null; /*key*/ if (b171shuffleJ) return b171shuffleJ;
    const b171d3SecurityJ = ((L.has("d3security")||L.has("source"))) ? parseD3SecurityB171Json(line) : null; /*key*/ if (b171d3SecurityJ) return b171d3SecurityJ;

    // ── Batch 172 JSON parsers — Symantec DLP ext, McAfee DLP ext, Zscaler DLP, Netskope DLP, Broadcom DLP
    const b172symantecDlpExtJ = ((L.has("source")||L.has("symantec_dlp"))) ? parseSymantecDlpExtJson(line) : null; /*key*/ if (b172symantecDlpExtJ) return b172symantecDlpExtJ;
    const b172mcAfeeDlpExtJ = ((L.has("mcafee_dlp")||L.has("source"))) ? parseMcAfeeDlpExtJson(line) : null; /*key*/ if (b172mcAfeeDlpExtJ) return b172mcAfeeDlpExtJ;
    const b172zscalerDlpJ = ((L.has("source")||L.has("zscaler_dlp"))) ? parseZscalerDlpJson(line) : null; /*key*/ if (b172zscalerDlpJ) return b172zscalerDlpJ;
    const b172netskopesDlpJ = ((L.has("netskope_dlp")||L.has("source"))) ? parseNetskopesDlpJson(line) : null; /*key*/ if (b172netskopesDlpJ) return b172netskopesDlpJ;
    const b172broadcomDlpJ = ((L.has("broadcom_dlp")||L.has("source"))) ? parseBroadcomDlpJson(line) : null; /*key*/ if (b172broadcomDlpJ) return b172broadcomDlpJ;

    // ── Batch 173 JSON parsers — Recorded Future ext, Mandiant Advantage, ThreatQ ext, Anomali ext, Cyware
    const b173recordedFutureExtJ = ((L.has("recorded_future")||L.has("source"))) ? parseRecordedFutureExtJson(line) : null; /*key*/ if (b173recordedFutureExtJ) return b173recordedFutureExtJ;
    const b173mandiantAdvJ = ((L.has("mandiant")||L.has("source"))) ? parseMandiantAdvJson(line) : null; /*key*/ if (b173mandiantAdvJ) return b173mandiantAdvJ;
      return undefined;
    };
    if (R[19] === 1) { const r = _part19(); if (r !== undefined) return r; }
    const _part20 = (): NormalizedLog | null | undefined => {
    const b173threatQExtJ = ((L.has("source")||L.has("threatq"))) ? parseThreatQExtJson(line) : null; /*key*/ if (b173threatQExtJ) return b173threatQExtJ;
    const b173anomaliExtJ = ((L.has("anomali")||L.has("source"))) ? parseAnomaliExtJson(line) : null; /*key*/ if (b173anomaliExtJ) return b173anomaliExtJ;
    const b173cywareJ = ((L.has("cyware")||L.has("source"))) ? parseCywareB173Json(line) : null; /*key*/ if (b173cywareJ) return b173cywareJ;

    // ── Batch 174 JSON parsers — Verifone, Ingenico, NCR, Toast POS, Square
    const b174verifoneJ = ((L.has("source")||L.has("verifone"))) ? parseVerifoneJson(line) : null; /*key*/ if (b174verifoneJ) return b174verifoneJ;
    const b174ingenicoJ = ((L.has("ingenico")||L.has("source"))) ? parseIngenicoJson(line) : null; /*key*/ if (b174ingenicoJ) return b174ingenicoJ;
    const b174ncrJ = ((L.has("ncr")||L.has("source"))) ? parseNcrJson(line) : null; /*key*/ if (b174ncrJ) return b174ncrJ;
    const b174toastPosJ = ((L.has("source")||L.has("toast_pos"))) ? parseToastPosJson(line) : null; /*key*/ if (b174toastPosJ) return b174toastPosJ;
    const b174squareJ = ((L.has("source")||L.has("square"))) ? parseSquareJson(line) : null; /*key*/ if (b174squareJ) return b174squareJ;

    // ── Batch 186 JSON parsers — Veriato, Teramind, Awareness Technologies, ObserveIT, Dtex Systems
    const b186veriatoJ = ((L.has("source")||L.has("veriato"))) ? parseVeriatoJson(line) : null; /*key*/ if (b186veriatoJ) return b186veriatoJ;
    const b186teramindJ = ((L.has("source")||L.has("teramind"))) ? parseTeramindJson(line) : null; /*key*/ if (b186teramindJ) return b186teramindJ;
    const b186awarenessTechJ = ((L.has("awareness_tech")||L.has("ispy")||L.has("source"))) ? parseAwarenessTechJson(line) : null; /*key*/ if (b186awarenessTechJ) return b186awarenessTechJ;
    const b186observeItJ = ((L.has("observeit")||L.has("source"))) ? parseObserveItJson(line) : null; /*key*/ if (b186observeItJ) return b186observeItJ;
    const b186dtexJ = ((L.has("dtex")||L.has("source"))) ? parseDtexJson(line) : null; /*key*/ if (b186dtexJ) return b186dtexJ;

    // ── Batch 187 JSON parsers — Cisco ISE ext, Aruba ClearPass ext, Forescout ext, Bradford Networks, Pulse Policy Secure
    const b187ciscoIseExtJ = ((L.has("ise")||L.has("source"))) ? parseCiscoIseExtJson(line) : null; /*key*/ if (b187ciscoIseExtJ) return b187ciscoIseExtJ;
    const b187arubaClearPassExtJ = ((L.has("clearpass")||L.has("source"))) ? parseArubaClearPassExtJson(line) : null; /*key*/ if (b187arubaClearPassExtJ) return b187arubaClearPassExtJ;
    const b187forescoutExtJ = ((L.has("forescout")||L.has("source"))) ? parseForescoutExtJson(line) : null; /*key*/ if (b187forescoutExtJ) return b187forescoutExtJ;
    const b187bradfordNacJ = ((L.has("bradford")||L.has("source"))) ? parseBradfordNacJson(line) : null; /*key*/ if (b187bradfordNacJ) return b187bradfordNacJ;
    const b187pulsePolicyJ = ((L.has("pulse")||L.has("source"))) ? parsePulsePolicyJson(line) : null; /*key*/ if (b187pulsePolicyJ) return b187pulsePolicyJ;

    // ── Batch 188 JSON parsers — Tanium extended, Carbon Black extended, Cybereason ext, ReaQta, Morphisec ext
    const b188taniumExtJ = ((L.has("source")||L.has("tanium"))) ? parseTaniumExtJson(line) : null; /*key*/ if (b188taniumExtJ) return b188taniumExtJ;
    const b188carbonBlackExtJ = ((L.has("carbonblack")||L.has("source"))) ? parseCarbonBlackExtJson(line) : null; /*key*/ if (b188carbonBlackExtJ) return b188carbonBlackExtJ;
    const b188cybereasonExtJ = ((L.has("cybereason")||L.has("source"))) ? parseCybereasonExtJson(line) : null; /*key*/ if (b188cybereasonExtJ) return b188cybereasonExtJ;
    const b188reaQtaExtJ = ((L.has("reaqta")||L.has("source"))) ? parseReaQtaExtJson(line) : null; /*key*/ if (b188reaQtaExtJ) return b188reaQtaExtJ;
    const b188morphisecExtJ = ((L.has("morphisec")||L.has("source"))) ? parseMorphisecExtJson(line) : null; /*key*/ if (b188morphisecExtJ) return b188morphisecExtJ;

    // ── Batch 189 JSON parsers — Terraform Cloud, Pulumi, AWS CDK, Crossplane, Ansible Tower ext
    const b189terraformCloudJ = ((L.has("source")||L.has("terraform_cloud"))) ? parseTerraformCloudJson(line) : null; /*key*/ if (b189terraformCloudJ) return b189terraformCloudJ;
    const b189pulumiJ = ((L.has("pulumi")||L.has("source"))) ? parsePulumiJson(line) : null; /*key*/ if (b189pulumiJ) return b189pulumiJ;
    const b189awsCdkJ = ((L.has("aws_cdk")||L.has("source"))) ? parseAwsCdkJson(line) : null; /*key*/ if (b189awsCdkJ) return b189awsCdkJ;
    const b189crossplaneJ = ((L.has("crossplane")||L.has("source"))) ? parseCrossplaneB189Json(line) : null; /*key*/ if (b189crossplaneJ) return b189crossplaneJ;
    const b189ansibleTowerExtJ = ((L.has("awx")||L.has("source"))) ? parseAnsibleTowerExtJson(line) : null; /*key*/ if (b189ansibleTowerExtJ) return b189ansibleTowerExtJ;
      return undefined;
    };
    if (R[20] === 1) { const r = _part20(); if (r !== undefined) return r; }
    const _part21 = (): NormalizedLog | null | undefined => {

    // ── Batch 191 JSON parsers — Cyborg Security, EclecticIQ, Recorded Future Hunt, ThreatQuotient Hunt, MITRE Navigator
    const b191eclecticIqJ = parseEclecticIqJson(line); if (b191eclecticIqJ) return b191eclecticIqJ;
    const b191rfHuntJ = parseRfHuntJson(line); if (b191rfHuntJ) return b191rfHuntJ;
    const b191tqHuntJ = parseTqHuntJson(line); if (b191tqHuntJ) return b191tqHuntJ;
    const b191mitreNavJ = parseMitreNavJson(line); if (b191mitreNavJ) return b191mitreNavJ;

    // ── Batch 192 JSON parsers — BitSight, SecurityScorecard, RiskRecon, Panorays, UpGuard

    // ── Batch 193 JSON parsers — Proofpoint TAP ext, Mimecast ext, Barracuda Email ext, Cisco Email ext, Agari ext
    const b193ciscoEmailExtJ = parseCiscoEmailExtJson(line); if (b193ciscoEmailExtJ) return b193ciscoEmailExtJ;

    // ── Batch 194 JSON parsers — kube-bench, kube-hunter, Polaris, OPA Gatekeeper, Kyverno

    // ── Batch 196 JSON parsers — Sysdig extended, Lacework extended, Prisma Cloud Compute, Aqua Wave, Orca extended
    const b196aquaWaveJ = parseAquaWaveB196Json(line); if (b196aquaWaveJ) return b196aquaWaveJ;

    // ── Batch 197 JSON parsers — Veeam ext, Cohesity ext, Rubrik ext, Druva, Acronis

    // ── Batch 198 JSON parsers — Infoblox ext, BlueCat, Men&Mice, EfficientIP, Cisco Umbrella ext

    // ── Batch 199 JSON parsers — Vulners, VulnDB, NVD feeds, EPSS, AttackerKB
    const b199nvdFeedJ = parseNvdFeedJson(line); if (b199nvdFeedJ) return b199nvdFeedJ;
    const b199attackerKbJ = parseAttackerKbJson(line); if (b199attackerKbJ) return b199attackerKbJ;

    // ── Batch 200 JSON parsers — AWS Security Lake, Azure Sentinel ext, GCP Chronicle, Google SecOps, Elastic Security ext
    const b200awsSecLakeJ = parseAwsSecLakeJson(line); if (b200awsSecLakeJ) return b200awsSecLakeJ;
      return undefined;
    };
    if (R[21] === 1) { const r = _part21(); if (r !== undefined) return r; }
    const _part22 = (): NormalizedLog | null | undefined => {

    // ── Batch 195 JSON parsers — Minerva Labs, Deep Instinct ext, Malwarebytes ext, Bitdefender ext, GridinSoft

    // ── Batch 190 JSON parsers — OneTrust ext, TrustArc, Privitar, BigID ext, Securiti.ai ext
    const b190oneTrustExtJ = ((L.has("onetrust")||L.has("source"))) ? parseOneTrustExtJson(line) : null; /*key*/ if (b190oneTrustExtJ) return b190oneTrustExtJ;
    const b190trustArcJ = ((L.has("source")||L.has("trustarc"))) ? parseTrustArcJson(line) : null; /*key*/ if (b190trustArcJ) return b190trustArcJ;
    const b190privitarJ = ((L.has("privitar")||L.has("source"))) ? parsePrivitarJson(line) : null; /*key*/ if (b190privitarJ) return b190privitarJ;
    const b190bigIdExtJ = ((L.has("bigid")||L.has("source"))) ? parseBigIdExtJson(line) : null; /*key*/ if (b190bigIdExtJ) return b190bigIdExtJ;
    const b190securitiAiJ = ((L.has("securiti")||L.has("source"))) ? parseSecuritiAiJson(line) : null; /*key*/ if (b190securitiAiJ) return b190securitiAiJ;

    // ── Batch 185 JSON parsers — Lenel, Software House, Genetec, Milestone XProtect, Bosch Video
    const b185lenelJ = ((L.has("lenel")||L.has("source"))) ? parseLenelJson(line) : null; /*key*/ if (b185lenelJ) return b185lenelJ;
    const b185softwareHouseJ = ((L.has("software_house")||L.has("source"))) ? parseSoftwareHouseJson(line) : null; /*key*/ if (b185softwareHouseJ) return b185softwareHouseJ;
    const b185genetecJ = ((L.has("genetec")||L.has("source"))) ? parseGenetecJson(line) : null; /*key*/ if (b185genetecJ) return b185genetecJ;
    const b185milestoneXprotectJ = ((L.has("milestone")||L.has("source"))) ? parseMilestoneXprotectJson(line) : null; /*key*/ if (b185milestoneXprotectJ) return b185milestoneXprotectJ;
    const b185boschVideoJ = ((L.has("bosch_video")||L.has("source"))) ? parseBoschVideoJson(line) : null; /*key*/ if (b185boschVideoJ) return b185boschVideoJ;

    // ── Batch 184 JSON parsers — NetApp ONTAP ext, Pure Storage, Dell PowerStore, HPE Nimble, IBM Spectrum
    const b184netAppOntapExtJ = ((L.has("ontap_ext")||L.has("source"))) ? parseNetAppOntapExtJson(line) : null; /*key*/ if (b184netAppOntapExtJ) return b184netAppOntapExtJ;
    const b184pureStorageJ = ((L.has("pure_storage")||L.has("source"))) ? parsePureStorageJson(line) : null; /*key*/ if (b184pureStorageJ) return b184pureStorageJ;
    const b184dellPowerStoreJ = ((L.has("powerstore")||L.has("source"))) ? parseDellPowerStoreJson(line) : null; /*key*/ if (b184dellPowerStoreJ) return b184dellPowerStoreJ;
    const b184hpeNimbleJ = ((L.has("nimble")||L.has("source"))) ? parseHpeNimbleJson(line) : null; /*key*/ if (b184hpeNimbleJ) return b184hpeNimbleJ;
    const b184ibmSpectrumJ = ((L.has("ibm_spectrum")||L.has("source"))) ? parseIbmSpectrumJson(line) : null; /*key*/ if (b184ibmSpectrumJ) return b184ibmSpectrumJ;

    // ── Batch 183 JSON parsers — Citrix ADC/NetScaler, F5 BIG-IP ext, Radware, A10 Networks, Avi Networks
    const b183citrixAdcJ = ((L.has("citrix_adc")||L.has("source"))) ? parseCitrixAdcJson(line) : null; /*key*/ if (b183citrixAdcJ) return b183citrixAdcJ;
    const b183f5BigIpExtJ = ((L.has("bigip_ext")||L.has("source"))) ? parseF5BigIpExtJson(line) : null; /*key*/ if (b183f5BigIpExtJ) return b183f5BigIpExtJ;
    const b183radwareJ = ((L.has("radware")||L.has("source"))) ? parseRadwareJson(line) : null; /*key*/ if (b183radwareJ) return b183radwareJ;
    const b183a10NetworksJ = ((L.has("a10_networks")||L.has("source"))) ? parseA10NetworksJson(line) : null; /*key*/ if (b183a10NetworksJ) return b183a10NetworksJ;
    const b183aviNetworksJ = ((L.has("avi_networks")||L.has("source"))) ? parseAviNetworksJson(line) : null; /*key*/ if (b183aviNetworksJ) return b183aviNetworksJ;

    // ── Batch 182 JSON parsers — IBM z/OS, IBM RACF ext, CA ACF2, Top Secret, Broadcom zSecure
    const b182zosJ = ((L.has("source")||L.has("zos"))) ? parseZosJson(line) : null; /*key*/ if (b182zosJ) return b182zosJ;
    const b182racfExtJ = ((L.has("racf_ext")||L.has("source"))) ? parseRacfExtJson(line) : null; /*key*/ if (b182racfExtJ) return b182racfExtJ;
    const b182caAcf2J = ((L.has("ca_acf2")||L.has("source"))) ? parseCaAcf2Json(line) : null; /*key*/ if (b182caAcf2J) return b182caAcf2J;
    const b182topSecretJ = ((L.has("source")||L.has("top_secret"))) ? parseTopSecretJson(line) : null; /*key*/ if (b182topSecretJ) return b182topSecretJ;
    const b182zSecureJ = ((L.has("source")||L.has("zsecure"))) ? parseZSecureJson(line) : null; /*key*/ if (b182zSecureJ) return b182zSecureJ;

    // ── Batch 181 JSON parsers — Imperva DAM, IBM Guardium ext, Oracle Audit Vault, McAfee DAM, Trustwave DbProtect
    const b181impervaDamJ = ((L.has("imperva_dam")||L.has("source"))) ? parseImpervaDamJson(line) : null; /*key*/ if (b181impervaDamJ) return b181impervaDamJ;
    const b181guardiumExtJ = ((L.has("guardium_ext")||L.has("source"))) ? parseGuardiumExtJson(line) : null; /*key*/ if (b181guardiumExtJ) return b181guardiumExtJ;
    const b181oracleAuditVaultJ = ((L.has("oracle_audit_vault")||L.has("source"))) ? parseOracleAuditVaultJson(line) : null; /*key*/ if (b181oracleAuditVaultJ) return b181oracleAuditVaultJ;
    const b181mcAfeeDamJ = ((L.has("mcafee_dam")||L.has("source"))) ? parseMcAfeeDamB181Json(line) : null; /*key*/ if (b181mcAfeeDamJ) return b181mcAfeeDamJ;
    const b181trustwaveDbJ = ((L.has("source")||L.has("trustwave_db"))) ? parseTrustwaveDbJson(line) : null; /*key*/ if (b181trustwaveDbJ) return b181trustwaveDbJ;
      return undefined;
    };
    if (R[22] === 1) { const r = _part22(); if (r !== undefined) return r; }
    const _part23 = (): NormalizedLog | null | undefined => {

    // ── Batch 180 JSON parsers — Ericsson OSS, Nokia NetAct, Huawei U2000, Cisco IOS XR, Juniper JunOS extended
    const b180ericssonOssJ = ((L.has("ericsson_oss")||L.has("source"))) ? parseEricssonOssJson(line) : null; /*key*/ if (b180ericssonOssJ) return b180ericssonOssJ;
    const b180nokiaNetActJ = ((L.has("nokia_netact")||L.has("source"))) ? parseNokiaNetActJson(line) : null; /*key*/ if (b180nokiaNetActJ) return b180nokiaNetActJ;
    const b180huaweiU2000J = ((L.has("huawei_u2000")||L.has("source"))) ? parseHuaweiU2000Json(line) : null; /*key*/ if (b180huaweiU2000J) return b180huaweiU2000J;
    const b180ciscoIosXrJ = ((L.has("cisco_iosxr")||L.has("source"))) ? parseCiscoIosXrJson(line) : null; /*key*/ if (b180ciscoIosXrJ) return b180ciscoIosXrJ;
    const b180junosExtJ = ((L.has("junos_ext")||L.has("source"))) ? parseJunosExtJson(line) : null; /*key*/ if (b180junosExtJ) return b180junosExtJ;

    // ── Batch 179 JSON parsers — Akamai Game Shield, AWS GameLift, Cloudflare Gaming, Riot Games Vanguard, Steam Guard
    const b179gameShieldJ = ((L.has("game_shield")||L.has("source"))) ? parseGameShieldJson(line) : null; /*key*/ if (b179gameShieldJ) return b179gameShieldJ;
    const b179gameLiftJ = ((L.has("gamelift")||L.has("source"))) ? parseGameLiftJson(line) : null; /*key*/ if (b179gameLiftJ) return b179gameLiftJ;
    const b179cfGamingJ = ((L.has("cf_gaming")||L.has("source"))) ? parseCfGamingJson(line) : null; /*key*/ if (b179cfGamingJ) return b179cfGamingJ;
    const b179vanguardJ = ((L.has("source")||L.has("vanguard"))) ? parseVanguardJson(line) : null; /*key*/ if (b179vanguardJ) return b179vanguardJ;
    const b179steamGuardJ = ((L.has("source")||L.has("steam_guard"))) ? parseSteamGuardJson(line) : null; /*key*/ if (b179steamGuardJ) return b179steamGuardJ;

    // ── Batch 178 JSON parsers — Johnson Controls, Siemens Desigo, Honeywell BMS, Schneider BMS, Delta Controls
    const b178johnsonCtrlJ = ((L.has("johnson_controls")||L.has("source"))) ? parseJohnsonCtrlJson(line) : null; /*key*/ if (b178johnsonCtrlJ) return b178johnsonCtrlJ;
    const b178siemensDesigoJ = ((L.has("desigo")||L.has("source"))) ? parseSiemensDesigoJson(line) : null; /*key*/ if (b178siemensDesigoJ) return b178siemensDesigoJ;
    const b178honeywellBmsJ = ((L.has("honeywell_bms")||L.has("source"))) ? parseHoneywellBmsJson(line) : null; /*key*/ if (b178honeywellBmsJ) return b178honeywellBmsJ;
    const b178schneiderBmsJ = ((L.has("schneider_bms")||L.has("source"))) ? parseSchneiderBmsJson(line) : null; /*key*/ if (b178schneiderBmsJ) return b178schneiderBmsJ;
    const b178deltaControlsJ = ((L.has("delta_controls")||L.has("source"))) ? parseDeltaControlsJson(line) : null; /*key*/ if (b178deltaControlsJ) return b178deltaControlsJ;

    // ── Batch 177 JSON parsers — Argus Cyber, GuardKnox, Upstream, C2A Security, AUTOCRYPT
    const b177argusCyberJ = ((L.has("argus_cyber")||L.has("source"))) ? parseArgusCyberJson(line) : null; /*key*/ if (b177argusCyberJ) return b177argusCyberJ;
    const b177guardKnoxJ = ((L.has("guardknox")||L.has("source"))) ? parseGuardKnoxJson(line) : null; /*key*/ if (b177guardKnoxJ) return b177guardKnoxJ;
    const b177upstreamJ = ((L.has("ecu_id")||L.has("source")||L.has("upstream")||L.has("vehicle_id")||L.has("vin"))) ? parseUpstreamJson(line) : null; /*key*/ if (b177upstreamJ) return b177upstreamJ;
    const b177c2aSecurityJ = ((L.has("c2a_security")||L.has("source"))) ? parseC2ASecurityJson(line) : null; /*key*/ if (b177c2aSecurityJ) return b177c2aSecurityJ;
    const b177autocryptJ = ((L.has("autocrypt")||L.has("source"))) ? parseAutocryptJson(line) : null; /*key*/ if (b177autocryptJ) return b177autocryptJ;

    // ── Batch 176 JSON parsers — GE Grid Solutions, Siemens Energy, Schneider Electric, ABB, Honeywell Forge Energy
    const b176geGridJ = ((L.has("ge_grid")||L.has("source"))) ? parseGeGridJson(line) : null; /*key*/ if (b176geGridJ) return b176geGridJ;
    const b176siemensEnergyJ = ((L.has("siemens_energy")||L.has("source"))) ? parseSiemensEnergyJson(line) : null; /*key*/ if (b176siemensEnergyJ) return b176siemensEnergyJ;
    const b176schneiderElecJ = ((L.has("schneider_elec")||L.has("source"))) ? parseSchneiderElecJson(line) : null; /*key*/ if (b176schneiderElecJ) return b176schneiderElecJ;
    const b176abbJ = ((L.has("abb")||L.has("source"))) ? parseAbbJson(line) : null; /*key*/ if (b176abbJ) return b176abbJ;
    const b176honeywellEnergyJ = ((L.has("honeywell_energy")||L.has("source"))) ? parseHoneywellEnergyJson(line) : null; /*key*/ if (b176honeywellEnergyJ) return b176honeywellEnergyJ;

    // ── Batch 175 JSON parsers — Relativity, Nuix, Exterro, ZL Technologies, Veritas eDiscovery
    const b175relativityJ = ((L.has("relativity")||L.has("source"))) ? parseRelativityJson(line) : null; /*key*/ if (b175relativityJ) return b175relativityJ;
    const b175nuixJ = ((L.has("nuix")||L.has("source"))) ? parseNuixJson(line) : null; /*key*/ if (b175nuixJ) return b175nuixJ;
    const b175exterroJ = ((L.has("exterro")||L.has("source"))) ? parseExterroJson(line) : null; /*key*/ if (b175exterroJ) return b175exterroJ;
    const b175zlTechJ = ((L.has("source")||L.has("zl_tech"))) ? parseZlTechJson(line) : null; /*key*/ if (b175zlTechJ) return b175zlTechJ;
    const b175veritasEdiscJ = ((L.has("source")||L.has("veritas_edisc"))) ? parseVeritasEdiscJson(line) : null; /*key*/ if (b175veritasEdiscJ) return b175veritasEdiscJ;
      return undefined;
    };
    if (R[23] === 1) { const r = _part23(); if (r !== undefined) return r; }
    const _part24 = (): NormalizedLog | null | undefined => {

    // ── Batch 170 JSON parsers — Iridium, Inmarsat, Starlink, AWS IoT Core, Azure IoT Hub
    const b170iridiumJ = ((L.has("iridium")||L.has("source"))) ? parseIridiumJson(line) : null; /*key*/ if (b170iridiumJ) return b170iridiumJ;
    const b170inmarsatJ = ((L.has("inmarsat")||L.has("source"))) ? parseInmarsatJson(line) : null; /*key*/ if (b170inmarsatJ) return b170inmarsatJ;
    const b170starlinkJ = ((L.has("source")||L.has("starlink"))) ? parseStarlinkJson(line) : null; /*key*/ if (b170starlinkJ) return b170starlinkJ;
    const b170awsIotJ = ((L.has("iot_core")||L.has("source")||L.has("thing_name"))&&(L.has("iot_core")||L.has("source")||L.has("vendor"))) ? parseAwsIotJson(line) : null; /*key*/ if (b170awsIotJ) return b170awsIotJ;
    const b170azureIotJ = ((L.has("device_id")||L.has("iothub")||L.has("source"))&&(L.has("iothub")||L.has("source")||L.has("vendor"))) ? parseAzureIotJson(line) : null; /*key*/ if (b170azureIotJ) return b170azureIotJ;

    // ── Batch 165 JSON parsers — IBM Quantum-Safe, Thales PQC, Entrust PQC, Palo Alto PQC, AWS KMS PQC
    const b165ibmQuantumSafeJ = ((L.has("quantum_safe")||L.has("source")||L.has("vendor"))) ? parseIbmQuantumSafeJson(line) : null; /*key*/ if (b165ibmQuantumSafeJ) return b165ibmQuantumSafeJ;
    const b165thalesPqcJ = ((L.has("dilithium")||L.has("kyber")||L.has("pqc")||L.has("quantum"))&&(L.has("source")||L.has("thales")||L.has("vendor"))) ? parseThalesPqcJson(line) : null; /*key*/ if (b165thalesPqcJ) return b165thalesPqcJ;
    const b165entrustPqcJ = ((L.has("cert_type")||L.has("hybrid")||L.has("pqc")||L.has("quantum"))&&(L.has("entrust")||L.has("source")||L.has("vendor"))) ? parseEntrustPqcJson(line) : null; /*key*/ if (b165entrustPqcJ) return b165entrustPqcJ;
    const b165paloPqcJ = ((L.has("palo_pqc")||L.has("source")||L.has("vendor"))) ? parsePaloPqcJson(line) : null; /*key*/ if (b165paloPqcJ) return b165paloPqcJ;
    const b165kmsPqcJ = ((L.has("hybrid_key")||L.has("ml_kem")||L.has("pqc")||L.has("quantum"))&&(L.has("kms")||L.has("source")||L.has("vendor"))) ? parseKmsPqcJson(line) : null; /*key*/ if (b165kmsPqcJ) return b165kmsPqcJ;

    // ── Batch 160 JSON parsers — AWS Lambda, Azure Functions, GCP Cloud Functions, Cloudflare Workers, Fastly Compute
    const b160lambdaJ = ((L.has("lambda")||L.has("source")||L.has("vendor"))) ? parseLambdaJson(line) : null; /*key*/ if (b160lambdaJ) return b160lambdaJ;
    const b160azureFuncJ = ((L.has("azure_functions")||L.has("source")||L.has("vendor"))) ? parseAzureFuncJson(line) : null; /*key*/ if (b160azureFuncJ) return b160azureFuncJ;
    const b160gcpFuncJ = ((L.has("cloud_functions")||L.has("source")||L.has("vendor"))) ? parseGcpFuncJson(line) : null; /*key*/ if (b160gcpFuncJ) return b160gcpFuncJ;
    const b160cfWorkersJ = ((L.has("cloudflare_workers")||L.has("source")||L.has("vendor"))) ? parseCfWorkersJson(line) : null; /*key*/ if (b160cfWorkersJ) return b160cfWorkersJ;
    const b160fastlyComputeJ = ((L.has("fastly_compute")||L.has("source")||L.has("vendor"))) ? parseFastlyComputeJson(line) : null; /*key*/ if (b160fastlyComputeJ) return b160fastlyComputeJ;

    // ── Batch 159 JSON parsers — Istio, Envoy, Linkerd, Consul Connect, AWS App Mesh
    const b159istioJ = ((L.has("istio")||L.has("source")||L.has("vendor"))) ? parseIstioJsonB159(line) : null; /*key*/ if (b159istioJ) return b159istioJ;
    const b159envoyJ = ((L.has("authority")||L.has("downstream_remote_address")||L.has("envoy")||L.has("source")||L.has("vendor"))&&(L.has("downstream_remote_address")||L.has("envoy")||L.has("response_flags")||L.has("source")||L.has("vendor"))&&(L.has("authority")||L.has("envoy")||L.has("response_code")||L.has("source")||L.has("upstream_host")||L.has("vendor"))) ? parseEnvoyJson(line) : null; /*key*/ if (b159envoyJ) return b159envoyJ;
    const b159linkerdJ = ((L.has("linkerd")||L.has("source")||L.has("vendor"))) ? parseLinkerdJsonB159(line) : null; /*key*/ if (b159linkerdJ) return b159linkerdJ;
    const b159consulConnectJ = ((L.has("consul_connect")||L.has("source")||L.has("vendor"))) ? parseConsulConnectJsonB159(line) : null; /*key*/ if (b159consulConnectJ) return b159consulConnectJ;
    const b159appMeshJ = ((L.has("appmesh")||L.has("source")||L.has("vendor"))) ? parseAppMeshJson(line) : null; /*key*/ if (b159appMeshJ) return b159appMeshJ;

    // ── Batch 158 JSON parsers — Kafka, RabbitMQ, ActiveMQ, NATS, Apache Pulsar
    const b158kafkaJ = ((L.has("kafka")||L.has("source")||L.has("vendor"))) ? parseKafkaJson(line) : null; /*key*/ if (b158kafkaJ) return b158kafkaJ;
    const b158rabbitMqJ = ((L.has("rabbitmq")||L.has("source")||L.has("vendor"))) ? parseRabbitMqJson(line) : null; /*key*/ if (b158rabbitMqJ) return b158rabbitMqJ;
    const b158activeMqJ = ((L.has("activemq")||L.has("source")||L.has("vendor"))) ? parseActiveMqJson(line) : null; /*key*/ if (b158activeMqJ) return b158activeMqJ;
    const b158natsJ = ((L.has("nats")||L.has("source")||L.has("vendor"))) ? parseNatsJson(line) : null; /*key*/ if (b158natsJ) return b158natsJ;
    const b158pulsarJ = ((L.has("pulsar")||L.has("source")||L.has("vendor"))) ? parsePulsarJson(line) : null; /*key*/ if (b158pulsarJ) return b158pulsarJ;

    // ── Batch 157 JSON parsers — GitHub Advanced Security, GitLab SAST, Bitbucket, Azure DevOps, Gerrit
    const b157githubAdvSecJ = ((L.has("github_advanced_security")||L.has("source")||L.has("vendor"))) ? parseGithubAdvSecJson(line) : null; /*key*/ if (b157githubAdvSecJ) return b157githubAdvSecJ;
    const b157gitlabSastJ = ((L.has("gitlab_sast")||L.has("source")||L.has("vendor"))) ? parseGitlabSastJson(line) : null; /*key*/ if (b157gitlabSastJ) return b157gitlabSastJ;
    const b157bitbucketJ = ((L.has("bitbucket")||L.has("source")||L.has("vendor"))) ? parseBitbucketJsonB157(line) : null; /*key*/ if (b157bitbucketJ) return b157bitbucketJ;
    const b157azureDevOpsJ = ((L.has("azure_devops")||L.has("source")||L.has("vendor"))) ? parseAzureDevOpsJson(line) : null; /*key*/ if (b157azureDevOpsJ) return b157azureDevOpsJ;
    const b157gerritJ = ((L.has("gerrit")||L.has("source")||L.has("vendor"))) ? parseGerritJson(line) : null; /*key*/ if (b157gerritJ) return b157gerritJ;
      return undefined;
    };
    if (R[24] === 1) { const r = _part24(); if (r !== undefined) return r; }
    const _part25 = (): NormalizedLog | null | undefined => {

    // ── Batch 156 JSON parsers — SLSA, Sigstore, in-toto, FOSSA, Dependency-Track
    const b156slsaJ = ((L.has("slsa")||L.has("source")||L.has("vendor"))) ? parseSlsaJson(line) : null; /*key*/ if (b156slsaJ) return b156slsaJ;
    const b156sigstoreJ = ((L.has("sigstore")||L.has("source")||L.has("vendor"))) ? parseSigstoreJson(line) : null; /*key*/ if (b156sigstoreJ) return b156sigstoreJ;
    const b156inTotoJ = ((L.has("in_toto")||L.has("source")||L.has("vendor"))) ? parseInTotoJsonB156(line) : null; /*key*/ if (b156inTotoJ) return b156inTotoJ;
    const b156fossaJ = ((L.has("fossa")||L.has("source")||L.has("vendor"))) ? parseFossaJson(line) : null; /*key*/ if (b156fossaJ) return b156fossaJ;
    const b156depTrackJ = ((L.has("dependency_track")||L.has("source")||L.has("vendor"))) ? parseDepTrackJson(line) : null; /*key*/ if (b156depTrackJ) return b156depTrackJ;

    // ── Batch 155 JSON parsers — KnowBe4, Proofpoint SA, Cofense, Infosec IQ, Mimecast Awareness
    const b155knowBe4J = ((L.has("knowbe4")||L.has("source")||L.has("vendor"))) ? parseKnowBe4JsonB155(line) : null; /*key*/ if (b155knowBe4J) return b155knowBe4J;
    const b155proofpointSaJ = ((L.has("product")||L.has("proofpoint_sa")||L.has("vendor"))) ? parseProofpointSaJson(line) : null; /*key*/ if (b155proofpointSaJ) return b155proofpointSaJ;
    const b155cofenseJ = ((L.has("cofense")||L.has("source")||L.has("vendor"))) ? parseCofenseB155Json(line) : null; /*key*/ if (b155cofenseJ) return b155cofenseJ;
    const b155infosecIqJ = ((L.has("infoseciq")||L.has("vendor"))) ? parseInfosecIqJson(line) : null; /*key*/ if (b155infosecIqJ) return b155infosecIqJ;

    // ── Batch 154 JSON parsers — Snowflake ext, Databricks, BigQuery ext, Redshift ext, Palantir
    const b154snowflakeExtJ = ((L.has("snowflake")||L.has("vendor"))) ? parseSnowflakeExtJson(line) : null; /*key*/ if (b154snowflakeExtJ) return b154snowflakeExtJ;
    const b154databricksExtJ = ((L.has("databricks")||L.has("vendor"))) ? parseDatabricksExtJson(line) : null; /*key*/ if (b154databricksExtJ) return b154databricksExtJ;
    const b154bigQueryExtJ = ((L.has("bigquery")||L.has("vendor"))) ? parseBigQueryExtJson(line) : null; /*key*/ if (b154bigQueryExtJ) return b154bigQueryExtJ;
    const b154redshiftExtJ = ((L.has("redshift")||L.has("vendor"))) ? parseRedshiftExtJson(line) : null; /*key*/ if (b154redshiftExtJ) return b154redshiftExtJ;
    const b154palantirJ = ((L.has("palantir")||L.has("vendor"))) ? parsePalantirJson(line) : null; /*key*/ if (b154palantirJ) return b154palantirJ;

    // ── Batch 153 JSON parsers — Datadog APM, New Relic extended, Dynatrace extended, AppDynamics, Elastic APM
    const b153datadogApmJ = ((L.has("datadog_apm")||L.has("dd_trace_id")||L.has("vendor"))) ? parseDatadogApmJson(line) : null; /*key*/ if (b153datadogApmJ) return b153datadogApmJ;
    const b153newRelicExtJ = ((L.has("instrumentation")||L.has("newrelic")||L.has("vendor"))) ? parseNewRelicExtJson(line) : null; /*key*/ if (b153newRelicExtJ) return b153newRelicExtJ;
    const b153dynatraceExtJ = ((L.has("dynatrace")||L.has("entityId")||L.has("vendor"))) ? parseDynatraceExtJson(line) : null; /*key*/ if (b153dynatraceExtJ) return b153dynatraceExtJ;
    const b153appDynamicsJ = ((L.has("appdynamics")||L.has("applicationName")||L.has("vendor"))) ? parseAppDynamicsJson(line) : null; /*key*/ if (b153appDynamicsJ) return b153appDynamicsJ;
    const b153elasticApmJ = ((L.has("elastic_apm")||L.has("transaction")||L.has("vendor"))) ? parseElasticApmJson(line) : null; /*key*/ if (b153elasticApmJ) return b153elasticApmJ;

    // ── Batch 152 JSON parsers — Wiz extended, Orca extended, Lacework extended, Prisma Cloud extended, Aqua Wave
    const b152wizExtJ = ((L.has("issueId")||L.has("vendor")||L.has("wiz"))) ? parseWizExtJson(line) : null; /*key*/ if (b152wizExtJ) return b152wizExtJ;
    const b152orcaExtJ = ((L.has("orca")||L.has("orca_score")||L.has("vendor"))) ? parseOrcaExtJson(line) : null; /*key*/ if (b152orcaExtJ) return b152orcaExtJ;
    const b152laceworkExtJ = ((L.has("lacework")||L.has("vendor"))) ? parseLaceworkExtJson(line) : null; /*key*/ if (b152laceworkExtJ) return b152laceworkExtJ;
    const b152prismaExtJ = ((L.has("policyId")||L.has("prisma")||L.has("vendor"))&&(L.has("alertRuleName")||L.has("cloudType")||L.has("prisma")||L.has("resource")||L.has("rrn")||L.has("vendor"))) ? parsePrismaExtJson(line) : null; /*key*/ if (b152prismaExtJ) return b152prismaExtJ;
    const b152aquaWaveJ = ((L.has("aqua_wave")||L.has("product")||L.has("vendor"))) ? parseAquaWaveJson(line) : null; /*key*/ if (b152aquaWaveJ) return b152aquaWaveJ;

    // ── Batch 151 JSON parsers — OSIsoft PI, GE Proficy, Honeywell Experion, Emerson DeltaV, Yokogawa Centum
    const b151osiSoftPiJ = ((L.has("osisoft")||L.has("pi_server")||L.has("vendor"))) ? parseOsiSoftPiJson(line) : null; /*key*/ if (b151osiSoftPiJ) return b151osiSoftPiJ;
    const b151geProficyJ = ((L.has("ge_proficy")||L.has("proficy")||L.has("vendor"))) ? parseGeProficyJson(line) : null; /*key*/ if (b151geProficyJ) return b151geProficyJ;
    const b151honeywellExpJ = ((L.has("experion")||L.has("honeywell_experion")||L.has("vendor"))) ? parseHoneywellExperionJson(line) : null; /*key*/ if (b151honeywellExpJ) return b151honeywellExpJ;
    const b151emersonDeltaVJ = ((L.has("deltav")||L.has("emerson_deltav")||L.has("vendor"))) ? parseEmersonDeltaVJson(line) : null; /*key*/ if (b151emersonDeltaVJ) return b151emersonDeltaVJ;
    const b151yokogawaJ = ((L.has("vendor")||L.has("yokogawa"))) ? parseYokogawaJson(line) : null; /*key*/ if (b151yokogawaJ) return b151yokogawaJ;

    // ── Batch 150 JSON parsers — Epic EHR, Cerner, Meditech, Imprivata, Nuance
    const b150epicEhrJ = ((L.has("application")||L.has("epic_ehr")||L.has("vendor"))) ? parseEpicEhrJson(line) : null; /*key*/ if (b150epicEhrJ) return b150epicEhrJ;
      return undefined;
    };
    if (R[25] === 1) { const r = _part25(); if (r !== undefined) return r; }
    const _part26 = (): NormalizedLog | null | undefined => {
    const b150cernerJ = ((L.has("cerner")||L.has("vendor"))) ? parseCernerJson(line) : null; /*key*/ if (b150cernerJ) return b150cernerJ;
    const b150meditechJ = ((L.has("meditech")||L.has("vendor"))) ? parseMeditechJson(line) : null; /*key*/ if (b150meditechJ) return b150meditechJ;
    const b150imprivataJ = ((L.has("imprivata")||L.has("vendor"))) ? parseImprivataJson(line) : null; /*key*/ if (b150imprivataJ) return b150imprivataJ;
    const b150nuanceJ = ((L.has("nuance")||L.has("vendor"))) ? parseNuanceJson(line) : null; /*key*/ if (b150nuanceJ) return b150nuanceJ;

    // ── Batch 149 JSON parsers — Actimize, NICE Actimize, Bottomline, Featurespace, BioCatch
    const b149actimizeJ = ((L.has("actimize")||L.has("vendor"))) ? parseActimizeJsonB149(line) : null; /*key*/ if (b149actimizeJ) return b149actimizeJ;
    const b149niceActimizeJ = ((L.has("nice_actimize")||L.has("vendor"))) ? parseNiceActimizeJson(line) : null; /*key*/ if (b149niceActimizeJ) return b149niceActimizeJ;
    const b149bottomlineJ = ((L.has("bottomline")||L.has("vendor"))) ? parseBottomlineJson(line) : null; /*key*/ if (b149bottomlineJ) return b149bottomlineJ;
    const b149featurespaceJ = ((L.has("featurespace")||L.has("vendor"))) ? parseFeaturespaceJsonB149(line) : null; /*key*/ if (b149featurespaceJ) return b149featurespaceJ;
    const b149bioCatchJ = ((L.has("biocatch")||L.has("vendor"))) ? parseBioCatchJson(line) : null; /*key*/ if (b149bioCatchJ) return b149bioCatchJ;

    // ── Batch 148 JSON parsers — BeyondCorp, Cloudflare Access, Zscaler ZPA, Netskope ZTNA, Illumio
    const b148beyondCorpJ = ((L.has("beyondcorp")||L.has("vendor"))) ? parseBeyondCorpJson(line) : null; /*key*/ if (b148beyondCorpJ) return b148beyondCorpJ;
    const b148cfAccessJ = ((L.has("cloudflare_access")||L.has("vendor"))) ? parseCfAccessJson(line) : null; /*key*/ if (b148cfAccessJ) return b148cfAccessJ;
    const b148zscalerZpaJ = ((L.has("vendor")||L.has("zscaler_zpa"))) ? parseZscalerZpaJson(line) : null; /*key*/ if (b148zscalerZpaJ) return b148zscalerZpaJ;
    const b148netskopeJ = ((L.has("netskope_ztna")||L.has("vendor"))) ? parseNetskopeB148Json(line) : null; /*key*/ if (b148netskopeJ) return b148netskopeJ;
    const b148illumioJ = ((L.has("illumio")||L.has("vendor"))) ? parseIllumioJson(line) : null; /*key*/ if (b148illumioJ) return b148illumioJ;

    // ── Batch 147 JSON parsers — Logstash, Fluentd, Vector, Cribl Stream, Graylog extended
    const b147logstashJ = ((L.has("logstash")||L.has("vendor"))) ? parseLogstashJsonB147(line) : null; /*key*/ if (b147logstashJ) return b147logstashJ;
    const b147fluentdJ = ((L.has("fluentd")||L.has("vendor"))) ? parseFluentdJsonB147(line) : null; /*key*/ if (b147fluentdJ) return b147fluentdJ;
    const b147vectorJ = ((L.has("component_id")||L.has("source_type")||L.has("vector")||L.has("vendor"))) ? parseVectorJson(line) : null; /*key*/ if (b147vectorJ) return b147vectorJ;
    const b147criblJ = ((L.has("cribl")||L.has("vendor"))) ? parseCriblJsonB147(line) : null; /*key*/ if (b147criblJ) return b147criblJ;
    const b147graylogExtJ = ((L.has("graylog")||L.has("vendor"))) ? parseGraylogExtJson(line) : null; /*key*/ if (b147graylogExtJ) return b147graylogExtJ;

    // ── Batch 146 JSON parsers — Falco extended, Sysdig, Aqua Security, Anchore, Snyk Container
    const b146falcoExtJ = ((L.has("falco")||L.has("vendor"))) ? parseFalcoExtJson(line) : null; /*key*/ if (b146falcoExtJ) return b146falcoExtJ;
    const b146sysdigJ = ((L.has("sysdig")||L.has("vendor"))) ? parseSysdigB146Json(line) : null; /*key*/ if (b146sysdigJ) return b146sysdigJ;
    const b146anchoreJ = ((L.has("anchore")||L.has("vendor"))) ? parseAnchoreJsonB146(line) : null; /*key*/ if (b146anchoreJ) return b146anchoreJ;
    const b146snykContainerJ = ((L.has("snyk_container")||L.has("vendor"))) ? parseSnykContainerJson(line) : null; /*key*/ if (b146snykContainerJ) return b146snykContainerJ;

    // ── Batch 145 JSON parsers — Cisco WLC ext, Aruba ClearPass, Ruckus ext, Juniper Mist ext, FortiAP
    const b145ciscoWlcExtJ = ((L.has("vendor")||L.has("wlc"))) ? parseCiscoWlcExtJson(line) : null; /*key*/ if (b145ciscoWlcExtJ) return b145ciscoWlcExtJ;
    const b145arubaClpJ = ((L.has("clearpass")||L.has("vendor"))) ? parseArubaClpJson(line) : null; /*key*/ if (b145arubaClpJ) return b145arubaClpJ;
    const b145ruckusExtJ = ((L.has("ruckus")||L.has("vendor"))) ? parseRuckusExtJson(line) : null; /*key*/ if (b145ruckusExtJ) return b145ruckusExtJ;
    const b145juniperMistExtJ = ((L.has("mist")||L.has("vendor"))) ? parseJuniperMistExtJson(line) : null; /*key*/ if (b145juniperMistExtJ) return b145juniperMistExtJ;
    const b145fortiApJ = ((L.has("fortiap")||L.has("vendor"))) ? parseFortiApJson(line) : null; /*key*/ if (b145fortiApJ) return b145fortiApJ;

    // ── Batch 144 JSON parsers — Venafi, DigiCert, Sectigo, AppViewX, cert-manager
    const b144venafiJ = ((L.has("venafi")||L.has("vendor"))) ? parseVenafiJsonB144(line) : null; /*key*/ if (b144venafiJ) return b144venafiJ;
    const b144digiCertJ = ((L.has("digicert")||L.has("vendor"))) ? parseDigiCertJsonB144(line) : null; /*key*/ if (b144digiCertJ) return b144digiCertJ;
      return undefined;
    };
    if (R[26] === 1) { const r = _part26(); if (r !== undefined) return r; }
    const _part27 = (): NormalizedLog | null | undefined => {
    const b144sectigoJ = ((L.has("sectigo")||L.has("vendor"))) ? parseSectigoJsonB144(line) : null; /*key*/ if (b144sectigoJ) return b144sectigoJ;
    const b144appViewXJ = ((L.has("appviewx")||L.has("vendor"))) ? parseAppViewXJsonB144(line) : null; /*key*/ if (b144appViewXJ) return b144appViewXJ;
    const b144certMgrJ = ((L.has("cert-manager")||L.has("vendor"))) ? parseCertManagerJsonB144(line) : null; /*key*/ if (b144certMgrJ) return b144certMgrJ;

    // ── Batch 143 JSON parsers — Viptela, VeloCloud, Prisma SD-WAN, Fortinet SD-WAN, Cato Networks
    const b143viptelaJ = ((L.has("vendor")||L.has("viptela"))) ? parseViptelaJson(line) : null; /*key*/ if (b143viptelaJ) return b143viptelaJ;
    const b143veloCloudJ = ((L.has("velocloud")||L.has("vendor"))) ? parseVeloCloudJson(line) : null; /*key*/ if (b143veloCloudJ) return b143veloCloudJ;
    const b143prismaSdwanJ = ((L.has("prisma-sdwan")||L.has("vendor"))) ? parsePrismaSdwanJson(line) : null; /*key*/ if (b143prismaSdwanJ) return b143prismaSdwanJ;
    const b143fortisdwanJ = ((L.has("fortisdwan")||L.has("vendor"))) ? parseFortisdwanJson(line) : null; /*key*/ if (b143fortisdwanJ) return b143fortisdwanJ;
    const b143catoJ = ((L.has("cato")||L.has("event_sub_type")||L.has("src_site_name")||L.has("threat_verdict")||L.has("vendor"))) ? parseCatoJsonB143(line) : null; /*key*/ if (b143catoJ) return b143catoJ;

    // ── Batch 142 JSON parsers — Forcepoint DLP, Digital Guardian, Nightfall, Cyberhaven, BigID
    const b142forcepointDlpJ = ((L.has("forcepoint")||L.has("vendor"))) ? parseForcepointDlpJson(line) : null; /*key*/ if (b142forcepointDlpJ) return b142forcepointDlpJ;
    const b142digitalGuardianJ = ((L.has("digital-guardian")||L.has("vendor"))) ? parseDigitalGuardianJsonB142(line) : null; /*key*/ if (b142digitalGuardianJ) return b142digitalGuardianJ;
    const b142nightfallJ = ((L.has("nightfall")||L.has("vendor"))) ? parseNightfallJsonB142(line) : null; /*key*/ if (b142nightfallJ) return b142nightfallJ;
    const b142cybehavenJ = ((L.has("cyberhaven")||L.has("vendor"))) ? parseCybehavenJson(line) : null; /*key*/ if (b142cybehavenJ) return b142cybehavenJ;

    // ── Batch 141 JSON parsers — DataDome, HUMAN Security, PerimeterX, Kount, Riskified
    const b141dataDomeJ = ((L.has("datadome")||L.has("vendor"))) ? parseDataDomeJsonB141(line) : null; /*key*/ if (b141dataDomeJ) return b141dataDomeJ;
    const b141humanSecurityJ = ((L.has("human-security")||L.has("vendor"))) ? parseHumanSecurityJson(line) : null; /*key*/ if (b141humanSecurityJ) return b141humanSecurityJ;
    const b141perimeterXJ = ((L.has("perimeterx")||L.has("vendor"))) ? parsePerimeterXJson(line) : null; /*key*/ if (b141perimeterXJ) return b141perimeterXJ;
    const b141kountJ = ((L.has("kount")||L.has("vendor"))) ? parseKountJson(line) : null; /*key*/ if (b141kountJ) return b141kountJ;
    const b141riskifiedJ = ((L.has("riskified")||L.has("vendor"))) ? parseRiskifiedJson(line) : null; /*key*/ if (b141riskifiedJ) return b141riskifiedJ;

    // ── Batch 140 JSON parsers — Salt Security, Noname, Traceable AI, Apigee, Cequence
    const b140saltSecurityJ = ((L.has("salt-security")||L.has("salt_security")||L.has("vendor"))) ? parseSaltSecurityJson(line) : null; /*key*/ if (b140saltSecurityJ) return b140saltSecurityJ;
    const b140nonameJ = ((L.has("noname")||L.has("vendor"))) ? parseNonameJson(line) : null; /*key*/ if (b140nonameJ) return b140nonameJ;
    const b140traceableJ = ((L.has("traceable")||L.has("vendor"))) ? parseTraceableJson(line) : null; /*key*/ if (b140traceableJ) return b140traceableJ;
    const b140apigeeJ = ((L.has("apigee")||L.has("environment")||L.has("source")||L.has("vendor"))&&(L.has("apigee")||L.has("proxyName")||L.has("source")||L.has("vendor"))&&(L.has("apigee")||L.has("organization")||L.has("source")||L.has("vendor"))) ? parseApigeeJson(line) : null; /*key*/ if (b140apigeeJ) return b140apigeeJ;
    const b140cequenceJ = ((L.has("cequence")||L.has("vendor"))) ? parseCequenceJson(line) : null; /*key*/ if (b140cequenceJ) return b140cequenceJ;

    // ── Batch 139 JSON parsers — Veeam, Cohesity, Rubrik, Commvault Extended, Zerto
    const b139veeamJ = ((L.has("veeam")||L.has("vendor"))) ? parseVeeamJson(line) : null; /*key*/ if (b139veeamJ) return b139veeamJ;
    const b139cohesityJ = ((L.has("cohesity")||L.has("vendor"))) ? parseCohesityB139Json(line) : null; /*key*/ if (b139cohesityJ) return b139cohesityJ;
    const b139rubrikJ = ((L.has("rubrik")||L.has("vendor"))) ? parseRubrikJson(line) : null; /*key*/ if (b139rubrikJ) return b139rubrikJ;
    const b139commvaultExtJ = ((L.has("commvault")||L.has("mediaAgent")||L.has("subclientName"))) ? parseCommvaultExtJson(line) : null; /*key*/ if (b139commvaultExtJ) return b139commvaultExtJ;
    const b139zertoJ = ((L.has("vendor")||L.has("zerto"))) ? parseZertoB139Json(line) : null; /*key*/ if (b139zertoJ) return b139zertoJ;

    // ── Batch 138 JSON parsers — Checkmarx SAST, Veracode, Semgrep, GitGuardian, Snyk SAST
    const b138checkmarxSastJ = ((L.has("checkmarx")||L.has("queryId")||L.has("sastScanId"))) ? parseCheckmarxSastJson(line) : null; /*key*/ if (b138checkmarxSastJ) return b138checkmarxSastJ;
    const b138veracodeJ = ((L.has("app_id")||L.has("vendor")||L.has("veracode"))) ? parseVeracodeJson(line) : null; /*key*/ if (b138veracodeJ) return b138veracodeJ;
    const b138semgrepJ = ((L.has("check_id")||L.has("semgrep")||L.has("vendor"))) ? parseSemgrepB138Json(line) : null; /*key*/ if (b138semgrepJ) return b138semgrepJ;
      return undefined;
    };
    if (R[27] === 1) { const r = _part27(); if (r !== undefined) return r; }
    const _part28 = (): NormalizedLog | null | undefined => {
    const b138gitGuardianJ = ((L.has("gitguardian")||L.has("incident_id")||L.has("vendor"))) ? parseGitGuardianJson(line) : null; /*key*/ if (b138gitGuardianJ) return b138gitGuardianJ;
    const b138snykSastJ = ((L.has("issueId")||L.has("snyk")||L.has("vendor"))) ? parseSnykSastJson(line) : null; /*key*/ if (b138snykSastJ) return b138snykSastJ;

    // ── Batch 137 JSON parsers — Attivo, TrapX, Illusive, Cymmetria, CounterCraft
    const b137attivoJ = ((L.has("attivo")||L.has("vendor"))) ? parseAttivoJson(line) : null; /*key*/ if (b137attivoJ) return b137attivoJ;
    const b137trapXJ = ((L.has("trapx")||L.has("vendor"))) ? parseTrapXJson(line) : null; /*key*/ if (b137trapXJ) return b137trapXJ;
    const b137illusiveJ = ((L.has("illusive")||L.has("vendor"))) ? parseIllusiveJson(line) : null; /*key*/ if (b137illusiveJ) return b137illusiveJ;
    const b137cymmetriaJ = ((L.has("cymmetria")||L.has("mazeHunter")||L.has("vendor"))) ? parseCymmetriaJson(line) : null; /*key*/ if (b137cymmetriaJ) return b137cymmetriaJ;
    const b137counterCraftJ = ((L.has("countercraft")||L.has("vendor"))) ? parseCounterCraftJson(line) : null; /*key*/ if (b137counterCraftJ) return b137counterCraftJ;

    // ── Batch 136 JSON parsers — HashiCorp Vault, Senhasegura, Wallix, Arcon PAM, CyberArk PTA
    const b136vaultExtJ = ((L.has("auth_token")||L.has("lease_id")||L.has("vault")||L.has("vendor"))) ? parseVaultExtJson(line) : null; /*key*/ if (b136vaultExtJ) return b136vaultExtJ;
    const b136senhaseguaJ = ((L.has("senhasegura")||L.has("vendor"))) ? parseSenhaseguaJson(line) : null; /*key*/ if (b136senhaseguaJ) return b136senhaseguaJ;
    const b136wallixJ = ((L.has("vendor")||L.has("wallix"))) ? parseWallixJson(line) : null; /*key*/ if (b136wallixJ) return b136wallixJ;
    const b136arconJ = ((L.has("arcon")||L.has("vendor"))) ? parseArconJson(line) : null; /*key*/ if (b136arconJ) return b136arconJ;
    const b136cyberarkPtaJ = ((L.has("cyberark")||L.has("pta_risk_score")||L.has("vendor"))) ? parseCyberarkPtaJson(line) : null; /*key*/ if (b136cyberarkPtaJ) return b136cyberarkPtaJ;

    // ── Batch 135 JSON parsers — Cisco Nexus, Arista EOS, Juniper EX, HPE Aruba, Extreme Networks
    const ciscoNexusJ = ((K.has("cisco")||K.has("feature")||K.has("mgmt0")||K.has("nxos")||K.has("nxos_version")||K.has("vdc"))&&(K.has("nxos_version")||K.has("vpc_id")||K.has("vxlan_vni"))&&(K.has("interface")||K.has("module"))) ? parseCiscoNexusJson(obj) : null; /*key*/ if (ciscoNexusJ) return ciscoNexusJ;
    const aristaEOSJ = ((K.has("eos_version")||K.has("mlag_id")||K.has("vxlan_vni"))&&(K.has("bgp_peer")||K.has("interface"))) ? parseAristaEOSJson(obj) : null; /*key*/ if (aristaEOSJ) return aristaEOSJ;
    const juniperEXJ = ((K.has("ae_interface")||K.has("junos_version")||K.has("rstp_root"))&&(K.has("interface")||K.has("vlan_id"))) ? parseJuniperEXJson(obj) : null; /*key*/ if (juniperEXJ) return juniperEXJ;
    const hpeArubaJ = ((K.has("auth_method")||K.has("radius_server"))&&(K.has("aruba_version")||K.has("client_mac")||K.has("ssid"))) ? parseHPEArubaJson(obj) : null; /*key*/ if (hpeArubaJ) return hpeArubaJ;
    const extremeNetworksJ = ((K.has("port")||K.has("vlan_name"))&&(K.has("elsm_state")||K.has("exos_version")||K.has("stacking_slot"))) ? parseExtremeNetworksJson(obj) : null; /*key*/ if (extremeNetworksJ) return extremeNetworksJ;

    // ── Batch 134 JSON parsers — Devo, Exabeam, LogSentinel, AT&T USM, FortiSIEM
    const devoJ = ((K.has("ingest_rate")||K.has("relay_id"))&&(K.has("devo_version")||K.has("domain")||K.has("table_name"))) ? parseDevoJson(obj) : null; /*key*/ if (devoJ) return devoJ;
    const exabeamJ = ((K.has("anomaly_type")||K.has("sequence_id"))&&(K.has("exabeam_version")||K.has("risk_score")||K.has("session_id"))) ? parseExabeamJson(obj) : null; /*key*/ if (exabeamJ) return exabeamJ;
    const logSentinelJ = ((K.has("audit_trail")||K.has("entry_type")||K.has("hash_chain")||K.has("logsentinel")||K.has("logsentinel_version")||K.has("signature"))&&(K.has("actor_id")||K.has("application_id")||K.has("logsentinel")||K.has("logsentinel_version"))&&(K.has("action")||K.has("signature"))) ? parseLogSentinelJson(obj) : null; /*key*/ if (logSentinelJ) return logSentinelJ;
      return undefined;
    };
    if (R[28] === 1) { const r = _part28(); if (r !== undefined) return r; }
    const _part29 = (): NormalizedLog | null | undefined => {
    const attUSMJ = parseATTUSMJson(obj); if (attUSMJ) return attUSMJ;
      return undefined;
    };
    if (R[29] === 1) { const r = _part29(); if (r !== undefined) return r; }
    const _part30 = (): NormalizedLog | null | undefined => {
    const fortiSIEMJ = ((K.has("device_group")||K.has("rule_name"))&&(K.has("fortisiem_version")||K.has("incident_id")||K.has("phCustId"))) ? parseFortiSIEMJson(obj) : null; /*key*/ if (fortiSIEMJ) return fortiSIEMJ;

    // ── Batch 133 JSON parsers — Rapid7 InsightVM, Tenable.sc, Qualys VMDR, OpenVAS, Axonius
    const rapid7InsightVMJ = ((K.has("insightvm_version")||K.has("scan_id")||K.has("vuln_id"))&&(K.has("asset_id")||K.has("insightvm_version"))) ? parseRapid7InsightVMJson(obj) : null; /*key*/ if (rapid7InsightVMJ) return rapid7InsightVMJ;
    const tenableSCJ = ((K.has("plugin_id")||K.has("repository_id")||K.has("tsc_version"))&&(K.has("scan_policy")||K.has("severity"))) ? parseTenableSCJson(obj) : null; /*key*/ if (tenableSCJ) return tenableSCJ;
    const qualysVMDRJ = ((K.has("cloud_agent")||K.has("detection_status"))&&(K.has("qid")||K.has("qualys_version")||K.has("subscription_id"))) ? parseQualysVMDRJson(obj) : null; /*key*/ if (qualysVMDRJ) return qualysVMDRJ;
    const openVASJ = ((K.has("nvt_oid")||K.has("openvas_version")||K.has("task_id"))&&(K.has("report_id")||K.has("threat"))) ? parseOpenVASJson(obj) : null; /*key*/ if (openVASJ) return openVASJ;
    const axoniusJ = ((K.has("enforcement_id")||K.has("query_id"))&&(K.has("adapter_name")||K.has("axonius_version")||K.has("device_id"))) ? parseAxoniusJson(obj) : null; /*key*/ if (axoniusJ) return axoniusJ;

    // ── Batch 132 JSON parsers — Microsoft Intune, Jamf Pro, VMware Workspace ONE, BlackBerry UEM, Ivanti MobileIron
    const microsoftIntuneJ = ((K.has("compliance_state")||K.has("policy_name"))&&(K.has("device_id")||K.has("enrollment_type")||K.has("intune_version"))) ? parseMicrosoftIntuneJson(obj) : null; /*key*/ if (microsoftIntuneJ) return microsoftIntuneJ;
    const jamfProJ = ((K.has("checkin_frequency")||K.has("mdm_command"))&&(K.has("computer_id")||K.has("jamf_version")||K.has("policy_id"))) ? parseJamfProJson(obj) : null; /*key*/ if (jamfProJ) return jamfProJ;
    const vmwareWorkspaceONEJ = ((K.has("aw_command")||K.has("profile_id"))&&(K.has("airwatch_version")||K.has("device_uuid")||K.has("enrollment_status"))) ? parseVMwareWorkspaceONEJson(obj) : null; /*key*/ if (vmwareWorkspaceONEJ) return vmwareWorkspaceONEJ;
    const blackBerryUEMJ = ((K.has("activation_type")||K.has("device_pin")||K.has("uem_version"))&&(K.has("container_id")||K.has("uem_policy"))) ? parseBlackBerryUEMJson(obj) : null; /*key*/ if (blackBerryUEMJ) return blackBerryUEMJ;
    const ivantiMobileIronJ = ((K.has("mi_command")||K.has("space_id"))&&(K.has("device_uuid")||K.has("mobileiron_version")||K.has("registration_state"))) ? parseIvantiMobileIronJson(obj) : null; /*key*/ if (ivantiMobileIronJ) return ivantiMobileIronJ;

    // ── Batch 131 JSON parsers — Jira SM, Zendesk, Salesforce SC, SAP SolMan, ManageEngine SD
    const jiraServiceManagementJ = ((K.has("request_type")||K.has("sla_breach"))&&(K.has("jsm_version")||K.has("queue_id")||K.has("ticket_id"))) ? parseJiraServiceManagementJson(obj) : null; /*key*/ if (jiraServiceManagementJ) return jiraServiceManagementJ;
    const zendeskJ = ((K.has("channel")||K.has("satisfaction_rating"))&&(K.has("assignee_id")||K.has("ticket_id")||K.has("zendesk_version"))) ? parseZendeskJson(obj) : null; /*key*/ if (zendeskJ) return zendeskJ;
    const salesforceServiceCloudJ = ((K.has("entitlement_id")||K.has("record_type"))&&(K.has("case_id")||K.has("org_id")||K.has("sfsc_version"))) ? parseSalesforceServiceCloudJson(obj) : null; /*key*/ if (salesforceServiceCloudJ) return salesforceServiceCloudJ;
    const sapSolutionManagerJ = ((K.has("client_id")||K.has("solman_version")||K.has("system_id"))&&(K.has("incident_id")||K.has("transport_id"))) ? parseSAPSolutionManagerJson(obj) : null; /*key*/ if (sapSolutionManagerJ) return sapSolutionManagerJ;
    const manageEngineServiceDeskJ = ((K.has("request_id")||K.has("sdp_version")||K.has("technician_id"))&&(K.has("category_id")||K.has("site_id"))) ? parseManageEngineServiceDeskJson(obj) : null; /*key*/ if (manageEngineServiceDeskJ) return manageEngineServiceDeskJ;

    // ── Batch 130 JSON parsers — Stamus, Gatewatcher, Awake, Lastline, StellarCyber
    const stamusNetworksJ = ((K.has("kill_chain")||K.has("stamus_version")||K.has("threat_signature"))&&K.has("proto")&&(K.has("srcIp")||K.has("src_ip"))) ? parseStamusNetworksJson(obj) : null; /*key*/ if (stamusNetworksJ) return stamusNetworksJ;
    const gatewatcherJ = ((K.has("gatewatcher_version")||K.has("malcore_score")||K.has("retrohunt"))&&(K.has("engine")||K.has("srcIp")||K.has("src_ip"))) ? parseGatewatcherJson(obj) : null; /*key*/ if (gatewatcherJ) return gatewatcherJ;
    const awakeSecurityJ = ((K.has("activity_id")||K.has("awake_version")||K.has("threat_score"))&&(K.has("device_id")||K.has("model_id"))) ? parseAwakeSecurityJson(obj) : null; /*key*/ if (awakeSecurityJ) return awakeSecurityJ;
    const lastlineJ = ((K.has("analysis_score")||K.has("lastline_version")||K.has("task_uuid"))&&(K.has("malware_name")||K.has("threat_class"))) ? parseLastlineJson(obj) : null; /*key*/ if (lastlineJ) return lastlineJ;
    const stellarCyberJ = ((K.has("fidelity")||K.has("kill_chain_stage"))&&(K.has("stellar_version")||K.has("story_id")||K.has("xdr_event_type"))) ? parseStellarCyberJson(obj) : null; /*key*/ if (stellarCyberJ) return stellarCyberJ;

    // ── Batch 129 JSON parsers — Abnormal, Area1, Agari, IRONSCALES, Vade
    const abnormalSecurityJ = ((K.has("recipient")||K.has("remediation_status")||K.has("sender_ip"))&&(K.has("abnormal_version")||K.has("attack_type")||K.has("threat_id"))) ? parseAbnormalSecurityJson(obj) : null; /*key*/ if (abnormalSecurityJ) return abnormalSecurityJ;
    const area1EmailJ = ((K.has("campaign_id")||K.has("final_disposition"))&&(K.has("area1_version")||K.has("disposition")||K.has("phish_score"))) ? parseArea1EmailJson(obj) : null; /*key*/ if (area1EmailJ) return area1EmailJ;
    const agariEmailJ = ((K.has("auth_results")||K.has("policy_evaluated"))&&(K.has("agari_version")||K.has("dmarc_result")||K.has("policy_action"))) ? parseAgariEmailJson(obj) : null; /*key*/ if (agariEmailJ) return agariEmailJ;
    const ironscalesJ = ((K.has("incident_id")||K.has("ironscales_version")||K.has("threat_verdict"))) ? parseIronscalesJson(obj) : null; /*key*/ if (ironscalesJ) return ironscalesJ;
    const vadeSecureJ = ((K.has("message_id")||K.has("spam_score"))&&(K.has("filter_verdict")||K.has("threat_category")||K.has("vade_version"))) ? parseVadeSecureJson(obj) : null; /*key*/ if (vadeSecureJ) return vadeSecureJ;

    // ── Batch 128 JSON parsers — Netskope, ZscalerZIA, McAfeeMVISION, SymantecCloudSOC, MSDefenderCA
    const netskopeSSEJ = ((K.has("dlp_profile")||K.has("traffic_type"))&&(K.has("app_session_id")||K.has("cloud_app")||K.has("netskope_version"))) ? parseNetskopeSSEJson(obj) : null; /*key*/ if (netskopeSSEJ) return netskopeSSEJ;
    const zscalerZIAJ = ((K.has("cloud_name")||K.has("url_category")||K.has("zia_version"))&&(K.has("policy_name")||K.has("threat_name")||K.has("tunneltype"))) ? parseZscalerZIAJson(obj) : null; /*key*/ if (zscalerZIAJ) return zscalerZIAJ;
    const mcafeeMVISIONJ = ((K.has("anomaly_type")||K.has("dlp_incident_id"))&&(K.has("cloud_service")||K.has("mvision_version")||K.has("policy_id"))) ? parseMcAfeeMVISIONCloudJson(obj) : null; /*key*/ if (mcafeeMVISIONJ) return mcafeeMVISIONJ;
    const symantecCloudSOCJ = ((K.has("application_id")||K.has("cloudsoc_version")||K.has("gatelet"))&&(K.has("audit_event")||K.has("threat_id"))) ? parseSymantecCloudSOCJson(obj) : null; /*key*/ if (symantecCloudSOCJ) return symantecCloudSOCJ;
      return undefined;
    };
    if (R[30] === 1) { const r = _part30(); if (r !== undefined) return r; }
    const _part31 = (): NormalizedLog | null | undefined => {
    const msDefenderCAJ = ((K.has("app_id")||K.has("cloud_app_security")||K.has("mcas")||K.has("mcas_version"))&&(K.has("app_name")||K.has("cloud_app_security")||K.has("investigation_priority")||K.has("mcas")||K.has("mcas_version")||K.has("saas_app"))&&(K.has("investigation_priority")||K.has("policy_id"))) ? parseMSDefenderCloudAppsJson(obj) : null; /*key*/ if (msDefenderCAJ) return msDefenderCAJ;

    // ── Batch 127 JSON parsers — ServiceNowGRC, MetricStream, Archer, LogicGate, OneTrust
    const serviceNowGRCJ = ((K.has("control_id")||K.has("risk_id")||K.has("snow_grc_version"))&&(K.has("assessment_id")||K.has("policy_id"))) ? parseServiceNowGRCJson(obj) : null; /*key*/ if (serviceNowGRCJ) return serviceNowGRCJ;
    const metricStreamJ = ((K.has("metricstream_version")||K.has("object_id")||K.has("workflow_id"))&&(K.has("audit_id")||K.has("risk_score"))) ? parseMetricStreamJson(obj) : null; /*key*/ if (metricStreamJ) return metricStreamJ;
    const archerGRCJ = ((K.has("content_id")||K.has("workflow_stage"))&&(K.has("application_id")||K.has("archer_version")||K.has("record_id"))) ? parseArcherGRCJson(obj) : null; /*key*/ if (archerGRCJ) return archerGRCJ;
    const logicGateJ = ((K.has("logicgate_version")||K.has("process_id")||K.has("step_id"))&&(K.has("record_id")||K.has("workflow_id"))) ? parseLogicGateJson(obj) : null; /*key*/ if (logicGateJ) return logicGateJ;
    const oneTrustJ = ((K.has("assessment_id")||K.has("dsr_id")||K.has("onetrust_version"))&&(K.has("consent_id")||K.has("incident_id"))) ? parseOneTrustJson(obj) : null; /*key*/ if (oneTrustJ) return oneTrustJ;

    // ── Batch 126 JSON parsers — Dragos, Nozomi, Claroty, Armis, Medigate
    const dragosPlatformJ = ((K.has("dragos_version")||K.has("indicator_id")||K.has("threat_group"))&&(K.has("asset_id")||K.has("detection_id"))) ? parseDragosPlatformJson(obj) : null; /*key*/ if (dragosPlatformJ) return dragosPlatformJ;
    const nozomiNetworksJ = ((K.has("ics_event")||K.has("protocol"))&&(K.has("alert_id")||K.has("id")||K.has("node_id")||K.has("nozomi_version"))) ? parseNozomiNetworksJson(obj) : null; /*key*/ if (nozomiNetworksJ) return nozomiNetworksJ;
    const clarotyPlatformJ = ((K.has("claroty_version")||K.has("network_id"))&&(K.has("asset_type")||K.has("policy_id"))) ? parseClarotyPlatformJson(obj) : null; /*key*/ if (clarotyPlatformJ) return clarotyPlatformJ;
    const armisPlatformJ = ((K.has("activity_uuid")||K.has("armis")||K.has("armis_version")||K.has("device_category"))&&(K.has("activity_uuid")||K.has("risk_score"))&&(K.has("activity_uuid")||K.has("alert_id")||K.has("armis")||K.has("armis_version")||K.has("device_category"))) ? parseArmisPlatformJson(obj) : null; /*key*/ if (armisPlatformJ) return armisPlatformJ;
    const medigateHealthJ = ((K.has("medical_device_type")||K.has("phi_risk"))&&(K.has("alert_id")||K.has("device_id")||K.has("medigate_version"))) ? parseMedigateHealthJson(obj) : null; /*key*/ if (medigateHealthJ) return medigateHealthJ;

    // ── Batch 125 JSON parsers — Consul, Puppet, Chef, SysAid, HaloITSM
    const consulAuditJ = ((K.has("RemoteAddr")||K.has("ip"))&&(K.has("Type")||K.has("event"))&&(K.has("Type")||K.has("consul_version")||K.has("event"))) ? parseConsulAuditJson(obj) : null; /*key*/ if (consulAuditJ) return consulAuditJ;
    const puppetAuditJ = (K.has("resources_changed")&&(K.has("catalog_version")||K.has("puppet_version"))&&(K.has("node")||K.has("puppet_version"))) ? parsePuppetAuditJson(obj) : null; /*key*/ if (puppetAuditJ) return puppetAuditJ;
    const chefAuditJ = (K.has("run_status")&&(K.has("hostname")||K.has("node"))) ? parseChefAuditJson(obj) : null; /*key*/ if (chefAuditJ) return chefAuditJ;
    const sysAidJ = ((K.has("ServiceRecordID")||K.has("ticket"))&&(K.has("Activity")||K.has("action"))&&(K.has("source")||K.has("sr_id")||K.has("sysaid_version")||K.has("ticket_subject")||K.has("vendor"))) ? parseSysAidJson(obj) : null; /*key*/ if (sysAidJ) return sysAidJ;
    const haloITSMJ = ((K.has("id")||K.has("ticket"))&&(K.has("ActionType")||K.has("action"))&&(K.has("assets")||K.has("halo")||K.has("halo_version")||K.has("source")||K.has("ticket_type")||K.has("vendor"))) ? parseHaloITSMJson(obj) : null; /*key*/ if (haloITSMJ) return haloITSMJ;

    // ── Batch 124 JSON parsers — Freshdesk, Intercom, Ivanti ITSM, Matrix42 + (5th: Freshdesk)
    const freshdeskJ = ((K.has("agent")||K.has("freshdesk_version")||K.has("helpdesk")||K.has("ticket_id"))&&(K.has("agent")||K.has("user"))&&(K.has("action")||K.has("event"))) ? parseFreshdeskJson(obj) : null; /*key*/ if (freshdeskJ) return freshdeskJ;
    const intercomJ = ((K.has("intercom_version")||K.has("workspace"))&&(K.has("admin")||K.has("user"))&&(K.has("intercom_version")||K.has("user"))) ? parseIntercomJson(obj) : null; /*key*/ if (intercomJ) return intercomJ;
    const ivantiITSMJ = ((K.has("RecId")||K.has("change_id"))&&(K.has("Activity")||K.has("action"))&&(K.has("business_object")||K.has("change_status")||K.has("ivanti")||K.has("ivanti_itsm_version")||K.has("source")||K.has("vendor"))) ? parseIvantiITSMJson(obj) : null; /*key*/ if (ivantiITSMJ) return ivantiITSMJ;
    const matrix42J = ((K.has("DeviceId")||K.has("device"))&&(K.has("EventType")||K.has("action"))&&(K.has("empirum")||K.has("matrix42")||K.has("matrix42_version")||K.has("source")||K.has("uem")||K.has("vendor"))) ? parseMatrix42Json(obj) : null; /*key*/ if (matrix42J) return matrix42J;

    // ── Batch 123 JSON parsers — Asterisk, FreeSWITCH, Kamailio, Twilio, Vonage
    const asteriskJ = ((K.has("asterisk_version")||K.has("channel")||K.has("proto"))&&(K.has("CallerIDNum")||K.has("src"))&&(K.has("asterisk_version")||K.has("event"))) ? parseAsteriskJson(obj) : null; /*key*/ if (asteriskJ) return asteriskJ;
    const freeswitchJ = ((K.has("Event-Name")||K.has("event"))&&(K.has("Core-UUID")||K.has("event")||K.has("freeswitch_version"))&&(K.has("Event-Name")||K.has("event")||K.has("freeswitch_version"))) ? parseFreeSWITCHJson(obj) : null; /*key*/ if (freeswitchJ) return freeswitchJ;
    const kamailioJ = ((K.has("Method")||K.has("method"))&&(K.has("src")||K.has("src-ip"))) ? parseKamailioJson(obj) : null; /*key*/ if (kamailioJ) return kamailioJ;
    const twilioJ = ((K.has("AccountSid")||K.has("account"))&&(K.has("Direction")||K.has("resource"))) ? parseTwilioJson(obj) : null; /*key*/ if (twilioJ) return twilioJ;
    const vonageJ = ((K.has("account")||K.has("api_key"))&&(K.has("account")||K.has("vonage_version"))&&(K.has("resource")||K.has("vonage_version"))) ? parseVonageJson(obj) : null; /*key*/ if (vonageJ) return vonageJ;

    // ── Batch 122 JSON parsers — Mattermost, Notion, Trello, Asana, HubSpot
    const mattermostJ = ((K.has("user")||K.has("user_id"))&&(K.has("action")||K.has("event"))) ? parseMattermostJson(obj) : null; /*key*/ if (mattermostJ) return mattermostJ;
    const notionJ = ((K.has("notion_version")||K.has("workspace"))&&(K.has("notion_version")||K.has("user"))&&(K.has("actor")||K.has("user"))) ? parseNotionJson(obj) : null; /*key*/ if (notionJ) return notionJ;
    const trelloJ = ((K.has("idMemberCreator")||K.has("user"))&&(K.has("action")||K.has("type"))) ? parseTrelloJson(obj) : null; /*key*/ if (trelloJ) return trelloJ;
    const asanaJ = ((K.has("created_by")||K.has("user"))&&(K.has("event")||K.has("type"))) ? parseAsanaJson(obj) : null; /*key*/ if (asanaJ) return asanaJ;
    const hubspotJ = ((K.has("user")||K.has("userId"))&&(K.has("action")||K.has("eventType"))) ? parseHubspotJson(obj) : null; /*key*/ if (hubspotJ) return hubspotJ;
      return undefined;
    };
    if (R[31] === 1) { const r = _part31(); if (r !== undefined) return r; }
    const _part32 = (): NormalizedLog | null | undefined => {

    // ── Batch 121 JSON parsers — Azure Container Registry, Azure Monitor, GCP Pub/Sub, Dataflow, Spanner
    const acrJ = ((K.has("loginServer")||K.has("registry"))&&(K.has("action")||K.has("operationName"))) ? parseAzureContainerRegistryJson(obj) : null; /*key*/ if (acrJ) return acrJ;
    const azMonitorJ = ((K.has("alert")||K.has("alertRuleName"))&&(K.has("affectedResource")||K.has("resource"))) ? parseAzureMonitorJson(obj) : null; /*key*/ if (azMonitorJ) return azMonitorJ;
    const gcpPubSubJ = ((K.has("subscription")||K.has("subscriptionName"))&&(K.has("topic")||K.has("topicName"))) ? parseGCPPubSubJson(obj) : null; /*key*/ if (gcpPubSubJ) return gcpPubSubJ;
    const gcpDataflowJ = (K.has("state")&&(K.has("id")||K.has("job"))) ? parseGCPDataflowJson(obj) : null; /*key*/ if (gcpDataflowJ) return gcpDataflowJ;
    const gcpSpannerJ = ((K.has("method")||K.has("methodName"))&&(K.has("instance")||K.has("resource"))&&(K.has("database_id")||K.has("gcp_spanner")||K.has("method")||K.has("source")||K.has("spanner_version")||K.has("vendor"))) ? parseGCPSpannerJson(obj) : null; /*key*/ if (gcpSpannerJ) return gcpSpannerJ;

    // ── Batch 120 JSON parsers — AWS Glue, ElastiCache, SNS, SQS, Kinesis
    const awsGlueJ = ((K.has("job")||K.has("jobName"))&&K.has("state")) ? parseAWSGlueJson(obj) : null; /*key*/ if (awsGlueJ) return awsGlueJ;
    const awsElastiCacheJ = ((K.has("CacheClusterId")||K.has("cluster"))&&K.has("event")) ? parseAWSElastiCacheJson(obj) : null; /*key*/ if (awsElastiCacheJ) return awsElastiCacheJ;
    const awsSNSJ = ((K.has("TopicArn")||K.has("topic"))&&(K.has("Status")||K.has("status"))) ? parseAWSSNSJson(obj) : null; /*key*/ if (awsSNSJ) return awsSNSJ;
    const awsSQSJ = ((K.has("QueueUrl")||K.has("queue"))&&K.has("messages")) ? parseAWSSQSJson(obj) : null; /*key*/ if (awsSQSJ) return awsSQSJ;
    const awsKinesisJ = ((K.has("ShardId")||K.has("shard"))&&(K.has("StreamName")||K.has("stream"))) ? parseAWSKinesisJson(obj) : null; /*key*/ if (awsKinesisJ) return awsKinesisJ;

    // ── Batch 119 JSON parsers — AWS Lambda, AWS RDS, AWS EKS, AWS Cognito, AWS Redshift
    const awsLambdaJ = ((K.has("function")||K.has("functionName")||K.has("function_name"))&&(K.has("function")||K.has("functionName")||K.has("function_name")||K.has("lambda_version")||K.has("requestId"))) ? parseAWSLambdaJson(obj) : null; /*key*/ if (awsLambdaJ) return awsLambdaJ;
    const awsRDSJ = ((K.has("command")||K.has("query_type"))&&(K.has("dbInstanceIdentifier")||K.has("instance"))) ? parseAWSRDSJson(obj) : null; /*key*/ if (awsRDSJ) return awsRDSJ;
    const awsEKSJ = ((K.has("requestURI")||K.has("verb"))&&(K.has("cluster")||K.has("objectRef"))) ? parseAWSEKSJson(obj) : null; /*key*/ if (awsEKSJ) return awsEKSJ;
    const awsCognitoJ = ((K.has("user")||K.has("userName")||K.has("userPoolId"))&&(K.has("event")||K.has("eventType"))) ? parseAWSCognitoJson(obj) : null; /*key*/ if (awsCognitoJ) return awsCognitoJ;
    const awsRedshiftJ = ((K.has("eventId")||K.has("queryType")||K.has("query_type"))&&(K.has("cluster")||K.has("clusterIdentifier"))) ? parseAWSRedshiftJson(obj) : null; /*key*/ if (awsRedshiftJ) return awsRedshiftJ;

    // ── Batch 118 JSON parsers — Microsoft Teams, Azure Storage, Azure Event Hub, GCP IAM, GCP Cloud SQL
    const msTeamsJ = ((K.has("Operation")||K.has("operation"))&&(K.has("UserId")||K.has("user"))) ? parseMicrosoftTeamsJson(obj) : null; /*key*/ if (msTeamsJ) return msTeamsJ;
    const azureStorageJ = ((K.has("StorageAccountName")||K.has("account"))&&(K.has("operation")||K.has("operationName"))) ? parseAzureStorageJson(obj) : null; /*key*/ if (azureStorageJ) return azureStorageJ;
    const azureEHJ = ((K.has("NamespaceName")||K.has("namespace"))&&(K.has("operation")||K.has("operationName"))) ? parseAzureEventHubJson(obj) : null; /*key*/ if (azureEHJ) return azureEHJ;
    const gcpIAMJ = ((K.has("gcp_version")||K.has("method"))&&(K.has("method")||K.has("methodName"))&&(K.has("project")||K.has("resource"))) ? parseGCPIAMJson(obj) : null; /*key*/ if (gcpIAMJ) return gcpIAMJ;
    const gcpCloudSQLJ = ((K.has("cloudsql_version")||K.has("instance"))&&(K.has("cloudsql_version")||K.has("method"))&&(K.has("method")||K.has("methodName"))) ? parseGCPCloudSQLJson(obj) : null; /*key*/ if (gcpCloudSQLJ) return gcpCloudSQLJ;

    // ── Batch 117 JSON parsers — Prisma Access, KubeArmor, Security Onion, Packetbeat, Rancher
    const prismaAccessJ = ((K.has("prisma_version")||K.has("tenant"))&&(K.has("dst")||K.has("src"))&&(K.has("app")||K.has("prisma_version"))) ? parsePrismaAccessJson(obj) : null; /*key*/ if (prismaAccessJ) return prismaAccessJ;
    const kubeArmorJ = (K.has("namespace")&&K.has("action")) ? parseKubeArmorJson(obj) : null; /*key*/ if (kubeArmorJ) return kubeArmorJ;
    const secOnionJ = ((K.has("alert")||K.has("rule"))) ? parseSecurityOnionJson(obj) : null; /*key*/ if (secOnionJ) return secOnionJ;
    const packetbeatJ = (K.has("type")&&(K.has("agent")||K.has("type"))&&K.has("source")) ? parsePacketbeatJson(obj) : null; /*key*/ if (packetbeatJ) return packetbeatJ;
    const rancherJ = (K.has("cluster")&&K.has("event")&&(K.has("namespace")||K.has("rancher")||K.has("rancher_version")||K.has("reason")||K.has("source")||K.has("vendor"))) ? parseRancherJson(obj) : null; /*key*/ if (rancherJ) return rancherJ;

    // ── Batch 116 JSON parsers — VMware NSX, HarfangLab, Centreon, Cylance OPTICS, Cisco Secure Endpoint
    const vmwareNSXJ = ((K.has("dst")||K.has("src"))&&K.has("action")) ? parseVMwareNSXJson(obj) : null; /*key*/ if (vmwareNSXJ) return vmwareNSXJ;
    const harfangLabJ = (K.has("hostname")&&(K.has("alert_id")||K.has("harfanglab_version")||K.has("type"))) ? parseHarfangLabJson(obj) : null; /*key*/ if (harfangLabJ) return harfangLabJ;
    const centreonJ = (K.has("check_result")&&K.has("host")) ? parseCentreonJson(obj) : null; /*key*/ if (centreonJ) return centreonJ;
    const cylanceOpticsJ = ((K.has("optics_version")||K.has("threat_class"))&&K.has("hostname")&&K.has("threat")) ? parseCylanceOPTICSJson(obj) : null; /*key*/ if (cylanceOpticsJ) return cylanceOpticsJ;
    const ciscoSEJ = (K.has("hostname")&&K.has("event")) ? parseCiscoSecureEndpointJson(obj) : null; /*key*/ if (ciscoSEJ) return ciscoSEJ;
      return undefined;
    };
    if (R[32] === 1) { const r = _part32(); if (r !== undefined) return r; }
    const _part33 = (): NormalizedLog | null | undefined => {

    // ── Batch 115 JSON parsers — WhatsUp Gold, SevOne, Cisco Crosswork, ThousandEyes, Riverbed
    const whatsUpJ = (K.has("state")&&K.has("device")) ? parseWhatsUpGoldJson(obj) : null; /*key*/ if (whatsUpJ) return whatsUpJ;
    const sevOneJ = (K.has("value")&&(K.has("indicator")||K.has("sevone_version"))&&K.has("device")) ? parseSevOneJson(obj) : null; /*key*/ if (sevOneJ) return sevOneJ;
    const crossworkJ = ((K.has("crosswork_version")||K.has("workflow"))&&K.has("device")&&(K.has("crosswork_version")||K.has("device"))) ? parseCiscoCrossworkJson(obj) : null; /*key*/ if (crossworkJ) return crossworkJ;
    const thousandEyesJ = ((K.has("test")||K.has("testId")||K.has("testName")||K.has("test_id")||K.has("test_name"))&&(K.has("metricsType")||K.has("metrics_type")||K.has("testType")||K.has("type"))) ? parseCiscoThousandEyesJson(obj) : null; /*key*/ if (thousandEyesJ) return thousandEyesJ;
    const riverbedJ = (K.has("response_time")&&K.has("app")) ? parseRiverbedJson(obj) : null; /*key*/ if (riverbedJ) return riverbedJ;

    // ── Batch 114 JSON parsers — Icinga, LogicMonitor, OpManager, NetCrunch, Observium
    const icingaJ = (K.has("check_result")&&K.has("host")&&(K.has("check_result")||K.has("icinga")||K.has("icinga_version")||K.has("source")||K.has("vendor"))) ? parseIcingaJson(obj) : null; /*key*/ if (icingaJ) return icingaJ;
    const logicMonitorJ = (K.has("datasource")&&K.has("device")) ? parseLogicMonitorJson(obj) : null; /*key*/ if (logicMonitorJ) return logicMonitorJ;
    const opManagerJ = (K.has("alarm")&&K.has("device")&&(K.has("entity")||K.has("manageengine")||K.has("opmanager")||K.has("opmanager_version")||K.has("source")||K.has("vendor"))) ? parseOpManagerJson(obj) : null; /*key*/ if (opManagerJ) return opManagerJ;
    const netCrunchJ = ((K.has("condition")||K.has("netcrunch_version"))&&K.has("node")&&(K.has("netcrunch_version")||K.has("node"))) ? parseNetCrunchJson(obj) : null; /*key*/ if (netCrunchJ) return netCrunchJ;
    const observiumJ = ((K.has("alert_rule")||K.has("observium_version"))&&K.has("state")&&K.has("device")) ? parseObserviumJson(obj) : null; /*key*/ if (observiumJ) return observiumJ;

    // ── Batch 113 JSON parsers — SwimLane SOAR, Shuffle SOAR, D3 SOAR, AlertLogic MDR, LogPoint SIEM
    const swimLaneJ = (K.has("case")&&(K.has("app")||K.has("playbook")||K.has("swimlane_version"))) ? parseSwimLaneJson(obj) : null; /*key*/ if (swimLaneJ) return swimLaneJ;
    const shuffleJ = (K.has("workflow")&&(K.has("action")||K.has("execution_id")||K.has("shuffle_version"))) ? parseShuffleSOARJson(obj) : null; /*key*/ if (shuffleJ) return shuffleJ;
    const d3soarJ = (K.has("incident")&&(K.has("d3_version")||K.has("playbook")||K.has("stage"))) ? parseD3SOARJson(obj) : null; /*key*/ if (d3soarJ) return d3soarJ;
    const alertLogicJ = (K.has("incident")&&(K.has("alertlogic_version")||K.has("class")||K.has("severity"))) ? parseAlertLogicJson(obj) : null; /*key*/ if (alertLogicJ) return alertLogicJ;
    const logPointJ = ((K.has("logpoint_version")||K.has("norm_id")||K.has("repo"))&&K.has("event_id")) ? parseLogPointJson(obj) : null; /*key*/ if (logPointJ) return logPointJ;

    // ── Batch 112 JSON parsers — Featurespace ARIC, NICE Actimize, Jumio, Sumsub, DataDome
    const featurespaceJ = (K.has("featurespace_version")&&K.has("entity")) ? parseFeaturespaceJson(obj) : null; /*key*/ if (featurespaceJ) return featurespaceJ;
    const actimizeJ = (K.has("actimize_version")&&K.has("account")) ? parseActimizeJson(obj) : null; /*key*/ if (actimizeJ) return actimizeJ;
    const jumioJ = (K.has("jumio_version")&&K.has("transaction")) ? parseJumioJson(obj) : null; /*key*/ if (jumioJ) return jumioJ;
    const sumsubJ = (K.has("applicant")&&K.has("sumsub_version")) ? parseSumsubJson(obj) : null; /*key*/ if (sumsubJ) return sumsubJ;
    const dataDomeJ = (K.has("datadome_version")&&K.has("endpoint")) ? parseDataDomeJson(obj) : null; /*key*/ if (dataDomeJ) return dataDomeJ;

    // ── Batch 111 JSON parsers — Medigate, Ordr, CyberX, Indegy, Zingbox
    const medigateJ = (K.has("medigate_version")&&K.has("device")) ? parseMedigateJson(obj) : null; /*key*/ if (medigateJ) return medigateJ;
    const ordrJ = (K.has("ordr_version")&&K.has("device")) ? parseOrdrJson(obj) : null; /*key*/ if (ordrJ) return ordrJ;
    const cyberXJ = (K.has("cyberx_version")&&K.has("asset")) ? parseCyberXJson(obj) : null; /*key*/ if (cyberXJ) return cyberXJ;
    const indegyJ = (K.has("indegy_version")&&K.has("device")) ? parseIndegyJson(obj) : null; /*key*/ if (indegyJ) return indegyJ;
    const zingboxJ = (K.has("zingbox_version")&&K.has("device")) ? parseZingboxJson(obj) : null; /*key*/ if (zingboxJ) return zingboxJ;

    // ── Batch 110 JSON parsers — FreeRADIUS, PacketFence, Cisco WLC, Microsoft NPS, Ruckus SmartZone
    const freeRadiusJ = (K.has("freeradius_version")&&K.has("auth_result")&&K.has("user")) ? parseFreeRADIUSJson(obj) : null; /*key*/ if (freeRadiusJ) return freeRadiusJ;
    const packetFenceJ = (K.has("packetfence_version")&&K.has("mac")) ? parsePacketFenceJson(obj) : null; /*key*/ if (packetFenceJ) return packetFenceJ;
    const ciscoWLCJ = (K.has("wlc_version")&&K.has("ap")) ? parseCiscoWLCJson(obj) : null; /*key*/ if (ciscoWLCJ) return ciscoWLCJ;
    const msNpsJ = (K.has("nps_version")&&K.has("result")&&K.has("user")) ? parseMicrosoftNPSJson(obj) : null; /*key*/ if (msNpsJ) return msNpsJ;
    const ruckusSZJ = ((K.has("apMac")||K.has("apName")||K.has("smartzone_version"))&&(K.has("clientMac")||K.has("smartzone_version")||K.has("ssid")||K.has("zoneName"))&&(K.has("ap")||K.has("apMac")||K.has("apName"))) ? parseRuckusSmartZoneJson(obj) : null; /*key*/ if (ruckusSZJ) return ruckusSZJ;
      return undefined;
    };
    if (R[33] === 1) { const r = _part33(); if (r !== undefined) return r; }
    const _part34 = (): NormalizedLog | null | undefined => {

    // ── Batch 109 JSON parsers — Notary v2/TUF, Docker Scout, Clair, Zarf, OpenSSF Scorecard
    const notaryJ = (K.has("notary_version")&&K.has("artifact")) ? parseNotaryJson(obj) : null; /*key*/ if (notaryJ) return notaryJ;
    const dockerScoutJ = (K.has("scout_version")&&K.has("image")) ? parseDockerScoutJson(obj) : null; /*key*/ if (dockerScoutJ) return dockerScoutJ;
    const clairJ = (K.has("clair_version")&&K.has("image")) ? parseClairJson(obj) : null; /*key*/ if (clairJ) return clairJ;
    const zarfJ = (K.has("package")&&K.has("zarf_version")) ? parseZarfJson(obj) : null; /*key*/ if (zarfJ) return zarfJ;
    const scorecardJ = (K.has("scorecard_version")&&K.has("repo")) ? parseOpenSSFScorecardJson(obj) : null; /*key*/ if (scorecardJ) return scorecardJ;

    // ── Batch 108 JSON parsers — Senhasegura PAM, ARCON PAM, IBM Security Verify, RSA AuthMgr, Duo
    const senhaseguraJ = (K.has("credential")&&K.has("senhasegura_version")) ? parseSenhaseguraJson(obj) : null; /*key*/ if (senhaseguraJ) return senhaseguraJ;
    const arconPAMJ = (K.has("arcon_version")&&K.has("account")) ? parseArconPAMJson(obj) : null; /*key*/ if (arconPAMJ) return arconPAMJ;
    const ibmVerifyJ = (K.has("verify_version")&&K.has("user")) ? parseIBMVerifyJson(obj) : null; /*key*/ if (ibmVerifyJ) return ibmVerifyJ;
    const rsaAuthJ = (K.has("rsa_version")&&K.has("auth_result")&&K.has("user")) ? parseRSAAuthManagerJson(obj) : null; /*key*/ if (rsaAuthJ) return rsaAuthJ;
    const duoJ = (K.has("duo_version")&&K.has("factor")&&K.has("user")) ? parseDuoSecurityJson(obj) : null; /*key*/ if (duoJ) return duoJ;

    // ── Batch 107 JSON parsers — Gravwell, OpenObserve, SigNoz, HyperDX, Better Stack
    const gravwellJ = (K.has("gravwell_version")&&K.has("well")) ? parseGravwellJson(obj) : null; /*key*/ if (gravwellJ) return gravwellJ;
    const openObserveJ = (K.has("openobserve_version")&&K.has("org")) ? parseOpenObserveJson(obj) : null; /*key*/ if (openObserveJ) return openObserveJ;
    const sigNozJ = (K.has("signoz_version")&&K.has("service")) ? parseSigNozJson(obj) : null; /*key*/ if (sigNozJ) return sigNozJ;
    const hyperDXJ = (K.has("hyperdx_version")&&K.has("team")) ? parseHyperDXJson(obj) : null; /*key*/ if (hyperDXJ) return hyperDXJ;
    const betterStackJ = (K.has("betterstack_version")&&K.has("source")) ? parseBetterStackJson(obj) : null; /*key*/ if (betterStackJ) return betterStackJ;

    // ── Batch 106 JSON parsers — Gloo Gateway, Ambassador, Kuma, Consul Connect, NGINX Plus API
    const glooJ = (K.has("gloo_version")&&K.has("upstream")) ? parseGlooGatewayJson(obj) : null; /*key*/ if (glooJ) return glooJ;
    const ambassadorJ = (K.has("ambassador_version")&&K.has("mapping")) ? parseAmbassadorJson(obj) : null; /*key*/ if (ambassadorJ) return ambassadorJ;
    const kumaJ = (K.has("kuma_version")&&K.has("policy")) ? parseKumaJson(obj) : null; /*key*/ if (kumaJ) return kumaJ;
    const consulConnectJ = (K.has("consul_version")&&K.has("service")) ? parseConsulConnectJson(obj) : null; /*key*/ if (consulConnectJ) return consulConnectJ;
    const nginxPlusJ = (K.has("nginx_plus_version")&&K.has("upstream")) ? parseNGINXPlusAPIJson(obj) : null; /*key*/ if (nginxPlusJ) return nginxPlusJ;

    // ── Batch 105 JSON parsers — Cilium, Hubble, Pixie, Falco syslog JSON, Sysdig Enterprise
    const ciliumJ = (K.has("cilium_version")&&K.has("policy")) ? parseCiliumJson(obj) : null; /*key*/ if (ciliumJ) return ciliumJ;
    const hubbleJ = (K.has("hubble_version")&&K.has("flow_id")) ? parseHubbleJson(obj) : null; /*key*/ if (hubbleJ) return hubbleJ;
    const pixieJ = (K.has("pixie_version")&&K.has("script")) ? parsePixieJson(obj) : null; /*key*/ if (pixieJ) return pixieJ;
    const falcoSyslogJ = (K.has("falco_version")&&K.has("proc_name")&&K.has("rule")) ? parseFalcoSyslogJson(obj) : null; /*key*/ if (falcoSyslogJ) return falcoSyslogJ;
    const sysdigEnterpriseJ = (K.has("sysdig_version")&&K.has("policy")) ? parseSysdigEnterpriseJson(obj) : null; /*key*/ if (sysdigEnterpriseJ) return sysdigEnterpriseJ;

    // ── Batch 104 JSON parsers — Temporal, Conductor, Zeebe, Camunda BPM, Apache Camel
    const temporalJ = (K.has("temporal_version")&&K.has("namespace")) ? parseTemporalJson(obj) : null; /*key*/ if (temporalJ) return temporalJ;
    const conductorJ = (K.has("conductor_version")&&K.has("workflow")) ? parseConductorJson(obj) : null; /*key*/ if (conductorJ) return conductorJ;
    const zeebeJ = (K.has("zeebe_version")&&K.has("process")) ? parseZeebeJson(obj) : null; /*key*/ if (zeebeJ) return zeebeJ;
    const camundaBPMJ = (K.has("camunda_version")&&K.has("process")) ? parseCamundaBPMJson(obj) : null; /*key*/ if (camundaBPMJ) return camundaBPMJ;
    const camelJ = (K.has("camel_version")&&K.has("route")) ? parseApacheCamelJson(obj) : null; /*key*/ if (camelJ) return camelJ;
      return undefined;
    };
    if (R[34] === 1) { const r = _part34(); if (r !== undefined) return r; }
    const _part35 = (): NormalizedLog | null | undefined => {

    // ── Batch 103 JSON parsers — Redpanda, Apache Pulsar, NATS Server, Kafka Connect, Debezium
    const redpandaJ = (K.has("redpanda_version")&&K.has("topic")) ? parseRedpandaJson(obj) : null; /*key*/ if (redpandaJ) return redpandaJ;
    const pulsarJ = (K.has("pulsar_version")&&K.has("topic")) ? parseApachePulsarJson(obj) : null; /*key*/ if (pulsarJ) return pulsarJ;
    const natsJ = (K.has("nats_version")&&K.has("subject")) ? parseNATSServerJson(obj) : null; /*key*/ if (natsJ) return natsJ;
    const kafkaConnectJ = (K.has("connect_version")&&K.has("connector")) ? parseKafkaConnectJson(obj) : null; /*key*/ if (kafkaConnectJ) return kafkaConnectJ;
    const debeziumJ = (K.has("debezium_version")&&K.has("connector")) ? parseDebeziumJson(obj) : null; /*key*/ if (debeziumJ) return debeziumJ;

    // ── Batch 102 JSON parsers — Milvus, Meilisearch, Typesense, ClickHouse, Apache Druid
    const milvusJ = (K.has("milvus_version")&&K.has("collection")) ? parseMilvusJson(obj) : null; /*key*/ if (milvusJ) return milvusJ;
    const meilisearchJ = (K.has("index")&&K.has("meilisearch_version")) ? parseMeilisearchJson(obj) : null; /*key*/ if (meilisearchJ) return meilisearchJ;
    const typesenseJ = (K.has("typesense_version")&&K.has("collection")) ? parseTypesenseJson(obj) : null; /*key*/ if (typesenseJ) return typesenseJ;
    const otIdsJ = ((K.has("alert")||K.has("function_code")||K.has("function_name"))) ? parseOtIdsJson(obj) : null; /*key*/ if (otIdsJ) return otIdsJ;
    const onvifJ = ((K.has("device")||K.has("device_ip"))) ? parseOnvifCameraJson(obj) : null; /*key*/ if (onvifJ) return onvifJ;
    const genetecAccJ = ((K.has("AccessPoint")||K.has("Cardholder")||K.has("Door"))&&(K.has("AccessPoint")||K.has("CredentialId")||K.has("UnitName"))&&K.has("EventType")) ? parseGenetecAccessJson(obj) : null; /*key*/ if (genetecAccJ) return genetecAccJ;
    const nutanixJ = (K.has("creationTimestampUsecs")&&(K.has("affectedEntityList")||K.has("alertTypeUuid"))) ? parseNutanixAuditJson(obj) : null; /*key*/ if (nutanixJ) return nutanixJ;
    const rubrikEvJ = (K.has("eventInfo")&&(K.has("clusterId")||K.has("eventSeriesId"))&&K.has("eventType")) ? parseRubrikEventJson(obj) : null; /*key*/ if (rubrikEvJ) return rubrikEvJ;
    const cohesityAlJ = (K.has("alertCode")&&K.has("alertSeverity")) ? parseCohesityAlertJson(obj) : null; /*key*/ if (cohesityAlJ) return cohesityAlJ;
    const powerscaleJ = (K.has("clientIpAddr")&&(K.has("isilonNodeId")||K.has("zoneName"))&&K.has("protocol")) ? parsePowerScaleJson(obj) : null; /*key*/ if (powerscaleJ) return powerscaleJ;
    const commvaultEvJ = (K.has("eventCode")&&(K.has("jobId")||K.has("subsystem"))&&K.has("description")) ? parseCommvaultEventJson(obj) : null; /*key*/ if (commvaultEvJ) return commvaultEvJ;
    const mimecastTtpJ = (K.has("userEmailAddress")&&(K.has("scanResult")||K.has("ttpDefinition"))) ? parseMimecastTTPJson(obj) : null; /*key*/ if (mimecastTtpJ) return mimecastTtpJ;
    const barracudaJ = (K.has("hdr_from")&&K.has("recipients")) ? parseBarracudaESSJson(obj) : null; /*key*/ if (barracudaJ) return barracudaJ;
    const rspamdJ = (K.has("symbols")&&(K.has("required_score")||K.has("score"))&&K.has("action")) ? parseRspamdJson(obj) : null; /*key*/ if (rspamdJ) return rspamdJ;
    const dmarcJ = (K.has("policy_published")&&K.has("record")) ? parseDmarcReportJson(obj) : null; /*key*/ if (dmarcJ) return dmarcJ;
    const gitlabAuditJ = (K.has("author_name")&&K.has("entity_type")&&(K.has("entity_path")||K.has("ip_address"))) ? parseGitLabAuditJson(obj) : null; /*key*/ if (gitlabAuditJ) return gitlabAuditJ;
    const bitbucketAudJ = (K.has("author")&&K.has("audit_type")&&(K.has("timestamp")||K.has("trace"))) ? parseBitbucketAuditJson(obj) : null; /*key*/ if (bitbucketAudJ) return bitbucketAudJ;
    const workdayJ = (K.has("requestTime")&&K.has("systemAccount")&&K.has("taskDisplayName")) ? parseWorkdayJson(obj) : null; /*key*/ if (workdayJ) return workdayJ;
    const zoomWhJ = (K.has("payload")&&K.has("event")) ? parseZoomWebhookJson(obj) : null; /*key*/ if (zoomWhJ) return zoomWhJ;
    const snowAuditJ = (K.has("sys_created_on")&&K.has("tablename")&&(K.has("documentkey")||K.has("record_checkpoint"))) ? parseServiceNowAuditJson(obj) : null; /*key*/ if (snowAuditJ) return snowAuditJ;
    const jamfWhJ = (K.has("webhook")&&K.has("event")) ? parseJamfWebhookJson(obj) : null; /*key*/ if (jamfWhJ) return jamfWhJ;
    const kandjiJ = (K.has("device")&&K.has("event_type")) ? parseKandjiJson(obj) : null; /*key*/ if (kandjiJ) return kandjiJ;
    const chromeRepJ = (K.has("event")) ? parseChromeReportingJson(obj) : null; /*key*/ if (chromeRepJ) return chromeRepJ;
    const argocdJ = (K.has("grpc.service")&&K.has("msg")&&(K.has("application")||K.has("user"))) ? parseArgoCDJson(obj) : null; /*key*/ if (argocdJ) return argocdJ;
    const zapJ = (K.has("ts")&&(K.has("caller")||K.has("logger"))&&K.has("level")) ? parseZapJson(obj) : null; /*key*/ if (zapJ) return zapJ;
      return undefined;
    };
    if (R[35] === 1) { const r = _part35(); if (r !== undefined) return r; }
    const _part36 = (): NormalizedLog | null | undefined => {
    const keycloakEvJ = (K.has("realmId")&&(K.has("clientId")||K.has("ipAddress"))&&K.has("type")) ? parseKeycloakEventJson(obj) : null; /*key*/ if (keycloakEvJ) return keycloakEvJ;
    const perconaAuditJ = (K.has("audit_record")) ? parsePerconaAuditJson(obj) : null; /*key*/ if (perconaAuditJ) return perconaAuditJ;
    const clickhouseJ = (K.has("ch_version")&&K.has("query_kind")) ? parseClickHouseJson(obj) : null; /*key*/ if (clickhouseJ) return clickhouseJ;
    const druidJ = (K.has("druid_version")&&K.has("datasource")) ? parseApacheDruidJson(obj) : null; /*key*/ if (druidJ) return druidJ;

    // ── Batch 101 JSON parsers — AWS Bedrock, Azure OpenAI, Google Vertex AI, Hugging Face, Cohere
    const awsBedrockJ = (K.has("bedrock_version")&&K.has("model_id")&&K.has("account_id")) ? parseAWSBedrockJson(obj) : null; /*key*/ if (awsBedrockJ) return awsBedrockJ;
    const azureOpenAIJ = ((K.has("aoai_version")||K.has("deployment"))&&K.has("resource_id")) ? parseAzureOpenAIJson(obj) : null; /*key*/ if (azureOpenAIJ) return azureOpenAIJ;
    const vertexAIJ = (K.has("project_id")&&(K.has("model")||K.has("vertex_version"))) ? parseVertexAIJson(obj) : null; /*key*/ if (vertexAIJ) return vertexAIJ;
    const huggingFaceJ = (K.has("org_id")&&(K.has("hf_version")||K.has("model"))) ? parseHuggingFaceJson(obj) : null; /*key*/ if (huggingFaceJ) return huggingFaceJ;
    const cohereJ = (K.has("org_id")&&(K.has("cohere_version")||K.has("model"))) ? parseCohereJson(obj) : null; /*key*/ if (cohereJ) return cohereJ;

    // ── Batch 100 JSON parsers — OpenAI API, LangSmith, Pinecone, Weaviate, Qdrant
    const openaiAPIJ = ((K.has("openai_version")||K.has("tokens_used"))&&K.has("org_id")&&K.has("model")) ? parseOpenAIAPIJson(obj) : null; /*key*/ if (openaiAPIJ) return openaiAPIJ;
    const langsmithJ = (K.has("run_id")&&(K.has("langsmith_version")||K.has("project"))) ? parseLangSmithJson(obj) : null; /*key*/ if (langsmithJ) return langsmithJ;
    const pineconeJ = (K.has("index_id")&&(K.has("operation")||K.has("pinecone_version"))) ? parsePineconeJson(obj) : null; /*key*/ if (pineconeJ) return pineconeJ;
    const weaviateJ = ((K.has("class")||K.has("objects_count"))&&(K.has("operation")||K.has("weaviate_version"))&&(K.has("latency_ms")||K.has("src_ip"))) ? parseWeaviateJson(obj) : null; /*key*/ if (weaviateJ) return weaviateJ;
    const qdrantJ = (K.has("collection")&&(K.has("operation")||K.has("qdrant_version"))) ? parseQdrantJson(obj) : null; /*key*/ if (qdrantJ) return qdrantJ;

    // ── Batch 99 JSON parsers — ProxySQL, PgBouncer, CockroachDB, TiDB, ScyllaDB
    const proxysqlJ = ((K.has("proxysql_version")||K.has("query_digest"))&&(K.has("error")||K.has("src_ip"))&&(K.has("hostgroup")||K.has("user"))) ? parseProxySQLJson(obj) : null; /*key*/ if (proxysqlJ) return proxysqlJ;
    const pgbouncerJ = ((K.has("pgbouncer_version")||K.has("pool_mode"))&&(K.has("client_addr")||K.has("database"))) ? parsePgBouncerJson(obj) : null; /*key*/ if (pgbouncerJ) return pgbouncerJ;
    const cockroachdbJ = (K.has("node_id")&&(K.has("crdb_version")||K.has("event_type"))) ? parseCockroachDBJson(obj) : null; /*key*/ if (cockroachdbJ) return cockroachdbJ;
    const tidbJ = (K.has("conn_id")&&(K.has("event")||K.has("tidb_version"))) ? parseTiDBJson(obj) : null; /*key*/ if (tidbJ) return tidbJ;
    const scylladbJ = ((K.has("keyspace")||K.has("scylladb_version"))&&K.has("node_id")) ? parseScyllaDBJson(obj) : null; /*key*/ if (scylladbJ) return scylladbJ;

    // ── Batch 98 JSON parsers — Pingdom, Uptime Robot, Checkly, Better Uptime, Robusta
    const pingdomJ = ((K.has("check_type")||K.has("pingdom_version"))&&K.has("check_id")) ? parsePingdomJson(obj) : null; /*key*/ if (pingdomJ) return pingdomJ;
    const uptimeRobotJ = (K.has("monitor_id")&&(K.has("alert_type")||K.has("uptime_robot_version"))) ? parseUptimeRobotJson(obj) : null; /*key*/ if (uptimeRobotJ) return uptimeRobotJ;
    const checklyJ = ((K.has("check_type")||K.has("checkly_version"))&&K.has("check_id")) ? parseChecklyJson(obj) : null; /*key*/ if (checklyJ) return checklyJ;
    const betterUptimeJ = (K.has("monitor_id")&&(K.has("betteruptime_version")||K.has("incident_id"))) ? parseBetterUptimeJson(obj) : null; /*key*/ if (betterUptimeJ) return betterUptimeJ;
    const robustaJ = (K.has("fingerprint")&&(K.has("alert_name")||K.has("robusta_version"))) ? parseRobustaJson(obj) : null; /*key*/ if (robustaJ) return robustaJ;

    // ── Batch 97 JSON parsers — Menlo Security, Perimeter 81, Appgate SDP, Versa Networks, Akamai ETP
    const menloSecurityJ = (K.has("dst_url")&&(K.has("isolation_mode")||K.has("menlo_version"))&&K.has("action")) ? parseMenloSecurityJson(obj) : null; /*key*/ if (menloSecurityJ) return menloSecurityJ;
    const perimeter81J = (K.has("tunnel_id")) ? parsePerimeter81Json(obj) : null; /*key*/ if (perimeter81J) return perimeter81J;
    const appgateJ = ((K.has("appgate_version")||K.has("entitlement"))&&K.has("device_id")) ? parseAppgateJson(obj) : null; /*key*/ if (appgateJ) return appgateJ;
    const versaNetworksJ = (K.has("tenant")&&K.has("site")&&(K.has("dst_ip")||K.has("src_ip"))) ? parseVersaNetworksJson(obj) : null; /*key*/ if (versaNetworksJ) return versaNetworksJ;
    const akamaiETPJ = (K.has("threat_id")&&(K.has("etp_version")||K.has("threat_type"))) ? parseAkamaiETPJson(obj) : null; /*key*/ if (akamaiETPJ) return akamaiETPJ;

    // ── Batch 96 JSON parsers — FleetDM, MobileIron, VMware Workspace ONE, IBM MaaS360, BlackBerry UEM
    const fleetdmJ = (K.has("host_id")&&(K.has("fleet_version")||K.has("policy_name"))) ? parseFleetDMJson(obj) : null; /*key*/ if (fleetdmJ) return fleetdmJ;
      return undefined;
    };
    if (R[36] === 1) { const r = _part36(); if (r !== undefined) return r; }
    const _part37 = (): NormalizedLog | null | undefined => {
    const mobileIronJ = ((K.has("mdm_version")||K.has("policy_violation"))&&K.has("device_id")) ? parseMobileIronJson(obj) : null; /*key*/ if (mobileIronJ) return mobileIronJ;
    const workspaceOneJ = ((K.has("compliance_status")||K.has("enrollment_status"))&&K.has("device_id")) ? parseWorkspaceONEJson(obj) : null; /*key*/ if (workspaceOneJ) return workspaceOneJ;
    const maaS360J = (K.has("device_id")&&(K.has("event")||K.has("maas360_version"))) ? parseMaaS360Json(obj) : null; /*key*/ if (maaS360J) return maaS360J;
    const blackberryUEMJ = ((K.has("activation_type")||K.has("device_pin")||K.has("uem_version"))&&(K.has("container_id")||K.has("uem_policy"))) ? parseBlackBerryUEMJson(obj) : null; /*key*/ if (blackberryUEMJ) return blackberryUEMJ;

    // ── Batch 95 JSON parsers — CodeQL, GitHub Advanced Security, Horusec, Gosec, Brakeman
    const codeqlJ = ((K.has("codeql_version")||K.has("rule_id"))&&K.has("alert_id")) ? parseCodeQLJson(obj) : null; /*key*/ if (codeqlJ) return codeqlJ;
    const ghasJ = (K.has("alert_number")&&K.has("repo")&&K.has("state")) ? parseGHASJson(obj) : null; /*key*/ if (ghasJ) return ghasJ;
    const horusecJ = ((K.has("horusec_version")||K.has("language"))&&K.has("rule_id")) ? parseHorusecJson(obj) : null; /*key*/ if (horusecJ) return horusecJ;
    const gosecJ = ((K.has("confidence")||K.has("gosec_version"))&&K.has("rule_id")) ? parseGosecJson(obj) : null; /*key*/ if (gosecJ) return gosecJ;
    const brakemanFlatJ = (K.has("brakeman_version")&&K.has("check_name")&&K.has("line")) ? parseBrakemanFlatJson(obj) : null; /*key*/ if (brakemanFlatJ) return brakemanFlatJ;

    // ── Batch 94 JSON parsers — Syft SBOM, Cosign/Sigstore, In-Toto, Rekor, Chainguard Enforce
    const syftJ = (K.has("packages_count")&&K.has("sbom_format")&&(K.has("image")||K.has("syft_version"))) ? parseSyftJson(obj) : null; /*key*/ if (syftJ) return syftJ;
    const cosignJ = (K.has("signature_status")&&(K.has("cosign_version")||K.has("keyless"))&&K.has("image")) ? parseCosignJson(obj) : null; /*key*/ if (cosignJ) return cosignJ;
    const inTotoJ = (K.has("layout")&&K.has("link_name")&&(K.has("in_toto_version")||K.has("threshold"))) ? parseInTotoJson(obj) : null; /*key*/ if (inTotoJ) return inTotoJ;
    const rekorJ = ((K.has("artifact_type")||K.has("rekor_version"))&&K.has("log_id")) ? parseRekorJson(obj) : null; /*key*/ if (rekorJ) return rekorJ;
    const chainguardEnforceJ = (K.has("cluster")&&K.has("policy")&&K.has("status")) ? parseChainguardEnforceJson(obj) : null; /*key*/ if (chainguardEnforceJ) return chainguardEnforceJ;

    // ── Batch 93 JSON parsers — Flux CD, Argo Rollouts, OpenShift, Rancher, Crossplane
    const fluxCDJ = ((K.has("flux_version")||K.has("revision"))&&K.has("kind")&&K.has("namespace")) ? parseFluxCDJson(obj) : null; /*key*/ if (fluxCDJ) return fluxCDJ;
    const argoRolloutsJ = (K.has("rollout")&&(K.has("canary_weight")||K.has("phase")||K.has("step_index"))&&K.has("namespace")) ? parseArgoRolloutsJson(obj) : null; /*key*/ if (argoRolloutsJ) return argoRolloutsJ;
    const openShiftJ = ((K.has("openshift_cluster")||K.has("openshift_user"))&&K.has("verb")&&K.has("resource")) ? parseOpenShiftJson(obj) : null; /*key*/ if (openShiftJ) return openShiftJ;
    const rancherJB51841 = (K.has("cluster")&&K.has("event")&&(K.has("namespace")||K.has("rancher")||K.has("rancher_version")||K.has("reason")||K.has("source")||K.has("vendor"))) ? parseRancherJson(obj) : null; /*key*/ if (rancherJB51841) return rancherJB51841;
    const crossplaneJ = ((K.has("claim")||K.has("compositeresource"))&&(K.has("crossplane_version")||K.has("provider"))&&K.has("status")) ? parseCrossplaneJson(obj) : null; /*key*/ if (crossplaneJ) return crossplaneJ;

    // ── Batch 92 JSON parsers — Apache Airflow, Prefect, Dagster, Kubeflow Pipelines, MLflow
    const airflowJ = (K.has("dag_id")&&(K.has("airflow_version")||K.has("operator")||K.has("try_number"))&&(K.has("execution_date")||K.has("state")||K.has("task_id"))) ? parseAirflowJson(obj) : null; /*key*/ if (airflowJ) return airflowJ;
    const prefectJ = (K.has("flow_run_id")&&(K.has("flow_name")||K.has("prefect_version"))) ? parsePrefectJson(obj) : null; /*key*/ if (prefectJ) return prefectJ;
    const dagsterJ = ((K.has("dagster_version")||K.has("job_name")||K.has("pipeline"))&&K.has("run_id")) ? parseDagsterJson(obj) : null; /*key*/ if (dagsterJ) return dagsterJ;
    const kubeflowPipelinesJ = ((K.has("kubeflow_version")||K.has("pipeline_name"))&&K.has("run_id")) ? parseKubeflowPipelinesJson(obj) : null; /*key*/ if (kubeflowPipelinesJ) return kubeflowPipelinesJ;
    const mlflowJ = ((K.has("experiment_name")||K.has("mlflow_version"))&&K.has("run_id")) ? parseMLflowJson(obj) : null; /*key*/ if (mlflowJ) return mlflowJ;

    // ── Batch 91 JSON parsers — Puppet Enterprise, SaltStack, Harness CI/CD, Spinnaker, Tekton
    const puppetEnterpriseJ = ((K.has("catalog_type")||K.has("puppet_catalog"))&&(K.has("node")||K.has("puppet_node"))&&(K.has("puppet_status")||K.has("status"))) ? parsePuppetEnterpriseJson(obj) : null; /*key*/ if (puppetEnterpriseJ) return puppetEnterpriseJ;
    const saltStackJ = ((K.has("jid")||K.has("salt_jid"))&&(K.has("minion")||K.has("salt_minion"))&&(K.has("function")||K.has("salt_function"))) ? parseSaltStackJson(obj) : null; /*key*/ if (saltStackJ) return saltStackJ;
    const harnessCICDJ = ((K.has("harness_pipeline")||K.has("pipeline_id"))&&(K.has("harness_status")||K.has("status"))) ? parseHarnessCICDJson(obj) : null; /*key*/ if (harnessCICDJ) return harnessCICDJ;
    const spinnakerJ = ((K.has("pipeline")||K.has("spinnaker_pipeline"))&&(K.has("application")||K.has("spinnaker_app"))&&(K.has("spinnaker_status")||K.has("status"))) ? parseSpinnakerJson(obj) : null; /*key*/ if (spinnakerJ) return spinnakerJ;
    const tektonJ = ((K.has("pipelinerun")||K.has("taskrun")||K.has("tekton_taskrun"))&&(K.has("status")||K.has("tekton_status"))) ? parseTektonJson(obj) : null; /*key*/ if (tektonJ) return tektonJ;

    // ── Batch 90 JSON parsers — RSA Archer GRC, MetricStream GRC, Styra DAS OPA, Cloud Custodian, Fugue

    // RSA Archer GRC — needs record_id (ARC-*) + module + risk_rating
    const rsaArcherJ = ((K.has("archer_module")||K.has("module"))&&(K.has("archer_record")||K.has("record_id"))) && (NG.has(7497059)||NG.has(6386275)) ? parseRSAArcherJson(obj) : null; /*key*/ /*lit:record_id,archer_record*/
    if (rsaArcherJ) return rsaArcherJ;
      return undefined;
    };
    if (R[37] === 1) { const r = _part37(); if (r !== undefined) return r; }
    const _part38 = (): NormalizedLog | null | undefined => {

    // MetricStream GRC — needs issue_id (MS-*) + framework + control + status
    const metricStreamJB51865 = ((K.has("metricstream_version")||K.has("object_id")||K.has("workflow_id"))&&(K.has("audit_id")||K.has("risk_score"))) && (NG.has(7169396)||NG.has(7299690)||NG.has(7827314)) ? parseMetricStreamJson(obj) : null; /*key*/ /*lit:metricstream_version,object_id,workflow_id*/
    if (metricStreamJB51865) return metricStreamJB51865;

    // Styra DAS / OPA — needs decision_id (SDA-*) + result (deny|allow) + policy
    const stryadasJ = ((K.has("decision_id")||K.has("styra_decision"))&&(K.has("opa_result")||K.has("result"))) && (NG.has(6579555)||NG.has(7566457)) ? parseStyradasJson(obj) : null; /*key*/ /*lit:decision_id,styra_decision*/
    if (stryadasJ) return stryadasJ;

    // Cloud Custodian — needs policy + violation + resource
    const cloudCustodianJ = ((K.has("c7n_violation")||K.has("violation"))&&(K.has("c7n_policy")||K.has("policy"))&&(K.has("c7n_resource")||K.has("resource"))) && (NG.has(7368556)||NG.has(6502254)) ? parseCloudCustodianJson(obj) : null; /*key*/ /*lit:policy,c7n_policy*/
    if (cloudCustodianJ) return cloudCustodianJ;

    // Fugue Cloud — needs rule_id (FBP-*) + status (FAIL|PASS) + resource
    const fugueCloudJ = ((K.has("fugue_rule")||K.has("rule_id"))&&(K.has("fugue_status")||K.has("status"))) && (NG.has(7501164)||NG.has(6714727)) ? parseFugueCloudJson(obj) : null; /*key*/ /*lit:rule_id,fugue_rule*/
    if (fugueCloudJ) return fugueCloudJ;

    // ── Batch 89 JSON parsers — D3 Security SOAR, Cyware SOAR, LogPoint SIEM, Randori ASM, RiskRecon ─

    // D3 Security SOAR — needs incident_id (D3-*) + playbook + action + status
    const d3SecurityJ = ((K.has("d3_playbook")||K.has("playbook"))&&(K.has("d3_incident")||K.has("incident_id"))) && (NG.has(6909539)||NG.has(6566751)) ? parseD3SecurityJson(obj) : null; /*key*/ /*lit:incident_id,d3_incident*/
    if (d3SecurityJ) return d3SecurityJ;

    // Cyware SOAR — needs case_id (CW-*) + workflow + phase + action
    const cywareJ = ((K.has("case_id")||K.has("cyware_case"))&&(K.has("cyware_workflow")||K.has("workflow"))) && (NG.has(6513011)||NG.has(6519159)) ? parseCywareJson(obj) : null; /*key*/ /*lit:case_id,cyware_case*/
    if (cywareJ) return cywareJ;

    // LogPoint SIEM — needs alert_id (LP-*) + rule + severity
    const logPointJB51891 = ((K.has("logpoint_version")||K.has("norm_id")||K.has("repo"))&&K.has("event_id")) ? parseLogPointJson(obj) : null; /*key*/
    if (logPointJB51891) return logPointJB51891;

    // Randori ASM — needs target_id (RAN-*) + exposure + service
    const randoriJ = ((K.has("exposure")||K.has("randori_exposure"))&&(K.has("randori_target")||K.has("target_id"))) && (NG.has(7627122)||NG.has(7496046)) ? parseRandoriJson(obj) : null; /*key*/ /*lit:target_id,randori_target*/
    if (randoriJ) return randoriJ;

    // RiskRecon — needs finding_id (RR-*) + issue_type + severity
    const riskReconJ = ((K.has("issue_type")||K.has("riskrecon_issue"))&&(K.has("finding_id")||K.has("riskrecon_finding"))) && (NG.has(6711662)||NG.has(7498099)) ? parseRiskReconJson(obj) : null; /*key*/ /*lit:finding_id,riskrecon_finding*/
    if (riskReconJ) return riskReconJ;

    // ── Batch 88 JSON parsers — Cymulate BAS, Pentera BAS, XM Cyber, SecurityScorecard, Instana APM ─────

    // Cymulate BAS — needs assessment_id (CYM-*) + simulation_type + outcome
    const cymulateJ = ((K.has("cymulate_type")||K.has("simulation_type"))&&(K.has("assessment_id")||K.has("cymulate_id"))) && (NG.has(6386547)||NG.has(6519149)) ? parseCymulateJson(obj) : null; /*key*/ /*lit:assessment_id,cymulate_id*/
    if (cymulateJ) return cymulateJ;

    // Pentera BAS — needs operation_id (PNT-*) + result (BYPASSED|BLOCKED) + technique
    const penteraJ = ((K.has("operation_id")||K.has("pentera_op"))&&(K.has("pentera_result")||K.has("result"))) && (NG.has(7303269)||NG.has(7365998)) ? parsePenteraJson(obj) : null; /*key*/ /*lit:operation_id,pentera_op*/
    if (penteraJ) return penteraJ;

    // XM Cyber — needs scenario_id (XMC-*) + risk + entity
    const xmCyberJ = ((K.has("scenario_id")||K.has("xmcyber_scenario"))&&(K.has("risk")||K.has("xmcyber_risk"))) && (NG.has(7562085)||NG.has(7892323)) ? parseXMCyberJson(obj) : null; /*key*/ /*lit:scenario_id,xmcyber_scenario*/
    if (xmCyberJ) return xmCyberJ;

    // SecurityScorecard — needs score + grade + domain
    const securityScorecardJ = ((K.has("grade")||K.has("ssc_grade"))&&(K.has("company")||K.has("domain"))&&(K.has("score")||K.has("ssc_score"))) && (NG.has(7562095)||NG.has(7566179)) ? parseSecurityScorecardJson(obj) : null; /*key*/ /*lit:score,ssc_score*/
    if (securityScorecardJ) return securityScorecardJ;

    // Instana APM — needs service + error_rate|latency_p99 + anomaly
    const instanaJ = ((K.has("anomaly")||K.has("instana_alert"))&&(K.has("error_rate")||K.has("instana_alert")||K.has("latency_p99"))&&(K.has("instana_service")||K.has("service"))) && (NG.has(7562610)||NG.has(6909555)) ? parseInstanaJson(obj) : null; /*key*/ /*lit:service,instana_service*/
    if (instanaJ) return instanaJ;

    // ── Batch 87 JSON parsers — Cisco Secure Email, Broadcom Email, Vade Secure, Avanan, Tessian ─────────

    // Cisco Secure Email — needs mid + verdict (MALICIOUS|SPAM) + action (DROP|QUARANTINE)
    const ciscoSecureEmailJ = ((K.has("cisco_esa_mid")||K.has("mid"))&&(K.has("cisco_esa_verdict")||K.has("verdict"))) && (NG.has(7170404)||NG.has(6515059)) ? parseCiscoSecureEmailJson(obj) : null; /*key*/ /*lit:mid,cisco_esa_mid*/
    if (ciscoSecureEmailJ) return ciscoSecureEmailJ;

    // Broadcom Email — needs msg_id (SYM-*) + verdict (MALWARE|SPAM) + action
    const broadcomEmailJ = ((K.has("broadcom_email_id")||K.has("msg_id"))&&(K.has("broadcom_verdict")||K.has("verdict"))) && (NG.has(7172967)||NG.has(6451823)) ? parseBroadcomEmailJson(obj) : null; /*key*/ /*lit:msg_id,broadcom_email_id*/
    if (broadcomEmailJ) return broadcomEmailJ;

    // Vade Secure — needs message_id (VS-*) + category (Phishing|Malware) + action
    const vadeSecureJB51935 = ((K.has("message_id")||K.has("spam_score"))&&(K.has("filter_verdict")||K.has("threat_category")||K.has("vade_version"))) && (NG.has(7758180)||NG.has(6711660)||NG.has(7628914)) ? parseVadeSecureJson(obj) : null; /*key*/ /*lit:vade_version,filter_verdict,threat_category*/
    if (vadeSecureJB51935) return vadeSecureJB51935;

    // Avanan — needs event_id (AV-*) + verdict (malicious) + type (BEC|Phishing)
    const avananJ = ((K.has("avanan_event")||K.has("event_id"))&&(K.has("avanan_verdict")||K.has("verdict"))) && (NG.has(6649445)||NG.has(6387297)) ? parseAvananJson(obj) : null; /*key*/ /*lit:event_id,avanan_event*/
    if (avananJ) return avananJ;

    // Tessian — needs event_id (TSS-*) + threat_type + risk_score
    const tessianJ = ((K.has("tessian_threat")||K.has("threat_type"))&&(K.has("event_id")||K.has("tessian_event"))) && (NG.has(6649445)||NG.has(7628147)) ? parseTessianJson(obj) : null; /*key*/ /*lit:event_id,tessian_event*/
    if (tessianJ) return tessianJ;

    // ── Batch 86 JSON parsers — Gurucul UEBA, DTEX Systems, ObserveIT, Lumu Networks, Gigamon ThreatINSIGHT

    // Gurucul UEBA — needs threat_model + risk_score + user
    const gurucuLJ = ((K.has("gurucul_model")||K.has("threat_model"))&&(K.has("gurucul_risk")||K.has("risk_score"))&&(K.has("gurucul_user")||K.has("user"))) && (NG.has(7628914)||NG.has(6780274)) ? parseGurucuLJson(obj) : null; /*key*/ /*lit:threat_model,gurucul_model*/
    if (gurucuLJ) return gurucuLJ;

    // DTEX Systems — needs event_type + risk_level + endpoint
    const dtexJ = ((K.has("dtex_risk")||K.has("risk_level"))&&(K.has("dtex_endpoint")||K.has("endpoint"))&&(K.has("dtex_event")||K.has("event_type"))) && (NG.has(6649445)||NG.has(6583397)) ? parseDTEXJson(obj) : null; /*key*/ /*lit:event_type,dtex_event*/
    if (dtexJ) return dtexJ;

    // ObserveIT — needs session_id (OIT-*) + action + risk_score
    const observeITJ = ((K.has("observeit_session")||K.has("session_id"))&&(K.has("action")||K.has("observeit_action"))) && (NG.has(7562611)||NG.has(7299699)) ? parseObserveITJson(obj) : null; /*key*/ /*lit:session_id,observeit_session*/
    if (observeITJ) return observeITJ;

    // Lumu Networks — needs incident_id (LUMU-*) + threat + src_ip
    const lumuNetworksJ = ((K.has("lumu_threat")||K.has("threat"))&&(K.has("incident_id")||K.has("lumu_incident"))) && (NG.has(6909539)||NG.has(7107949)) ? parseLumuNetworksJson(obj) : null; /*key*/ /*lit:incident_id,lumu_incident*/
    if (lumuNetworksJ) return lumuNetworksJ;

    // Gigamon ThreatINSIGHT — needs detection_id (GIG-*) + threat_category + src_ip
    const gigamonThreatInsightJ = ((K.has("detection_id")||K.has("gigamon_detection"))&&(K.has("gigamon_threat")||K.has("threat_category"))) && (NG.has(6579572)||NG.has(6777191)) ? parseGigamonThreatInsightJson(obj) : null; /*key*/ /*lit:detection_id,gigamon_detection*/
    if (gigamonThreatInsightJ) return gigamonThreatInsightJ;

    // ── Batch 85 JSON parsers — DataSunrise, Imperva SecureSphere DB, Oracle AVDF, McAfee DAM, SolarWinds DAM

    // DataSunrise — needs session_id (DS-*) + query_type + blocked
    const dataSunriseJ = ((K.has("datasunrise_query")||K.has("query_type"))&&(K.has("datasunrise_session")||K.has("session_id"))) && (NG.has(7562611)||NG.has(6578548)) ? parseDataSunriseJson(obj) : null; /*key*/ /*lit:session_id,datasunrise_session*/
    if (dataSunriseJ) return dataSunriseJ;

    // Imperva SecureSphere DB — needs db_user + sql_verb + action (BLOCK|ALLOW|ALERT)
    const impervaSecureSphereJ = ((K.has("securesphere_verb")||K.has("sql_verb"))&&(K.has("db_user")||K.has("securesphere_user"))&&(K.has("action")||K.has("securesphere_action"))) && (NG.has(6578783)||NG.has(7562595)) ? parseImpervaSecureSphereJson(obj) : null; /*key*/ /*lit:db_user,securesphere_user*/
    if (impervaSecureSphereJ) return impervaSecureSphereJ;

    // Oracle AVDF — needs alert_name + db_user + policy
    const oracleAVDFJ = ((K.has("avdf_user")||K.has("db_user"))&&(K.has("alert_name")||K.has("avdf_alert"))) && (NG.has(6384741)||NG.has(6387300)) ? parseOracleAVDFJson(obj) : null; /*key*/ /*lit:alert_name,avdf_alert*/
    if (oracleAVDFJ) return oracleAVDFJ;

    // McAfee DAM — needs statement_risk + db_host + sql_verb
    const mcAfeeDamJ = ((K.has("db_host")||K.has("mcafee_dam_host"))&&(K.has("mcafee_dam_risk")||K.has("statement_risk"))&&(K.has("mcafee_dam_verb")||K.has("sql_verb"))) && (NG.has(7566433)||NG.has(7168865)) ? parseMcAfeeDamJson(obj) : null; /*key*/ /*lit:statement_risk,mcafee_dam_risk*/
    if (mcAfeeDamJ) return mcAfeeDamJ;

    // SolarWinds DAM — needs instance + event (Permission|Login_Fail|DDL)
    const solarWindsDAMJ = ((K.has("instance")||K.has("swdam_instance"))&&(K.has("event")||K.has("swdam_event"))) && (NG.has(6909555)||NG.has(7567204)) ? parseSolarWindsDAMJson(obj) : null; /*key*/ /*lit:instance,swdam_instance*/
    if (solarWindsDAMJ) return solarWindsDAMJ;

    // ── Batch 84 JSON parsers — Apigee, Tyk, MuleSoft, AWS API GW, Azure APIM ──────────────────────

    // Apigee — needs apiproxy + organization + status
    const apigeeGatewayJ = ((K.has("apigee_proxy")||K.has("apiproxy"))&&(K.has("apigee_org")||K.has("org")||K.has("organization"))) && (NG.has(6385769)) ? parseApigeeGatewayJson(obj) : null; /*key*/ /*lit:apiproxy,apigee_proxy*/
    if (apigeeGatewayJ) return apigeeGatewayJ;
      return undefined;
    };
    if (R[38] === 1) { const r = _part38(); if (r !== undefined) return r; }
    const _part39 = (): NormalizedLog | null | undefined => {

    // Tyk — needs api_id + org_id + status
    const tykGatewayJ = ((K.has("api_id")||K.has("tyk_api_id"))&&(K.has("org_id")||K.has("tyk_org"))) && (NG.has(6385769)||NG.has(7633259)) ? parseTykGatewayJson(obj) : null; /*key*/ /*lit:api_id,tyk_api_id*/
    if (tykGatewayJ) return tykGatewayJ;

    // MuleSoft — needs policy + app + api_version + status
    const muleSoftGatewayJ = ((K.has("anypoint_api")||K.has("api_version"))&&(K.has("app")||K.has("mule_app"))&&(K.has("anypoint_policy")||K.has("policy"))) && (NG.has(7368556)||NG.has(6385273)) ? parseMuleSoftGatewayJson(obj) : null; /*key*/ /*lit:policy,anypoint_policy*/
    if (muleSoftGatewayJ) return muleSoftGatewayJ;

    // AWS API Gateway — needs apiId + requestId + resourcePath + status
    const awsAPIGatewayJ = ((K.has("resourcePath")||K.has("routeKey"))&&(K.has("apiId")||K.has("aws_apigw_id")||K.has("restApiId"))&&(K.has("aws_request_id")||K.has("requestId"))) && (NG.has(6385769)||NG.has(7497075)||NG.has(6387571)) ? parseAWSAPIGatewayJson(obj) : null; /*key*/ /*lit:apiid,restapiid,aws_apigw_id*/
    if (awsAPIGatewayJ) return awsAPIGatewayJ;

    // Azure APIM — needs service + api + operation + status
    const azureAPIManagementJ = ((K.has("api")||K.has("apim_api"))&&(K.has("apim_service")||K.has("service"))&&(K.has("apim_operation")||K.has("operation"))) && (NG.has(7562610)||NG.has(6385769)) ? parseAzureAPIManagementJson(obj) : null; /*key*/ /*lit:service,apim_service*/
    if (azureAPIManagementJ) return azureAPIManagementJ;

    // ── Batch 83 JSON parsers — Imperva Cloud WAF, Barracuda WAF, DenyAll WAF, Radware AppWall, FortiWeb

    // Imperva Cloud WAF — needs site_id + attack_type + action (REQ_BLOCKED)
    const impervaCloudWAFJ = ((K.has("imperva_site_id")||K.has("site_id"))&&(K.has("attack_type")||K.has("rule_id"))&&K.has("action")) && (NG.has(7563636)||NG.has(6909296)) ? parseImpervaCloudWAFJson(obj) : null; /*key*/ /*lit:site_id,imperva_site_id*/
    if (impervaCloudWAFJ) return impervaCloudWAFJ;

    // Barracuda WAF — needs log_type=WF + attack_detail + action (DENY|ALLOW)
    const barracudaWAFJ = ((K.has("attack_detail")||K.has("barracuda_attack"))&&(K.has("barracuda_waf")||K.has("log_type"))) && (NG.has(6386804)||NG.has(6447474)) ? parseBarracudaWAFJson(obj) : null; /*key*/ /*lit:attack_detail,barracuda_attack*/
    if (barracudaWAFJ) return barracudaWAFJ;

    // DenyAll WAF — needs threat (SQLI|XSS|LFI) + decision (BLOCKED) + score
    const denyAllWAFJ = ((K.has("decision")||K.has("denyall_action"))&&(K.has("denyall_threat")||K.has("threat"))) && (NG.has(7628914)||NG.has(6579566)) ? parseDenyAllWAFJson(obj) : null; /*key*/ /*lit:threat,denyall_threat*/
    if (denyAllWAFJ) return denyAllWAFJ;

    // Radware AppWall — needs violation_type + action (Block|Allow) + policy
    const radwareAppWallJ = ((K.has("radware_violation")||K.has("violation_type"))&&(K.has("action")||K.has("appwall_action"))) && (NG.has(7760239)||NG.has(7496036)) ? parseRadwareAppWallJson(obj) : null; /*key*/ /*lit:violation_type,radware_violation*/
    if (radwareAppWallJ) return radwareAppWallJ;

    // FortiWeb — needs type=attack + main_type + action (Deny|Block) + policy
    const fortiWebJ = ((K.has("fortiweb_attack")||K.has("main_type"))&&(K.has("action")||K.has("fortiweb_action"))&&(K.has("fortiweb_event")||K.has("type"))) && (NG.has(7168361)||NG.has(6713202)) ? parseFortiWebJson(obj) : null; /*key*/ /*lit:main_type,fortiweb_attack*/
    if (fortiWebJ) return fortiWebJ;

    // ── Batch 82 JSON parsers — Fastly WAF, Akamai Kona, F5 Silverline, Sucuri WAF, Reblaze ──────────

    // Fastly Next-Gen WAF — needs rule_id|fastly_waf_rule + type (sqli|xss|rce|…)
    const fastlyNGWAFJ = ((K.has("fastly_waf_rule")||K.has("rule_id"))&&(K.has("anomaly_score")||K.has("type"))) && (NG.has(7501164)||NG.has(6709619)) ? parseFastlyNGWAFJson(obj) : null; /*key*/ /*lit:rule_id,fastly_waf_rule*/
    if (fastlyNGWAFJ) return fastlyNGWAFJ;

    // Akamai Kona — needs ruleId|akamai_rule_id + ruleGroup (sql|xss|traversal) + action
    const akamaiKonaJ = ((K.has("akamai_rule_id")||K.has("ruleId"))&&(K.has("action")||K.has("ruleGroup"))) && (NG.has(7501164)||NG.has(6384481)) ? parseAkamaiKonaJson(obj) : null; /*key*/ /*lit:ruleid,akamai_rule_id*/
    if (akamaiKonaJ) return akamaiKonaJ;

    // F5 Silverline — needs violation|f5_silverline_event + sig_id + policy
    const f5SilverlineJ = ((K.has("f5_silverline_event")||K.has("violation"))&&(K.has("policy")||K.has("sig_id"))) && (NG.has(7760239)||NG.has(6698335)) ? parseF5SilverlineJson(obj) : null; /*key*/ /*lit:violation,f5_silverline_event*/
    if (f5SilverlineJ) return f5SilverlineJ;

    // Sucuri WAF — needs attack|sucuri_attack + domain + clientIP
    const sucuriWAFJ = ((K.has("attack")||K.has("sucuri_attack"))&&(K.has("clientIP")||K.has("domain"))) && (NG.has(6386804)||NG.has(7566691)) ? parseSucuriWAFJson(obj) : null; /*key*/ /*lit:attack,sucuri_attack*/
    if (sucuriWAFJ) return sucuriWAFJ;

    // Reblaze — needs ip|reblaze_ip + reason + action (block|allow|monitor)
    const reblazeJ = ((K.has("ip")||K.has("reblaze_ip"))&&(K.has("action")||K.has("reason"))&&(K.has("reason")||K.has("reblaze")||K.has("reblaze_ip")||K.has("site")||K.has("source")||K.has("tags"))) ? parseReblazeJson(obj) : null; /*key*/
    if (reblazeJ) return reblazeJ;

    // ── Batch 81 JSON parsers — Symantec DLP, Digital Guardian, Nightfall AI, QNAP, Synology ────────

    // Symantec DLP — needs policy_name + incident_id + action (blocked|detected) + user
    const symantecDLPJ = ((K.has("policy_name")||K.has("symantec_dlp_incident"))&&(K.has("blocked_status")||K.has("data_owner")||K.has("detection_server")||K.has("incident_id")||K.has("symantec_dlp_incident"))&&(K.has("action")||K.has("incident_id"))) && (NG.has(7368556)||NG.has(7567725)) ? parseSymantecDLPJson(obj) : null; /*key*/ /*lit:policy_name,symantec_dlp_incident*/
    if (symantecDLPJ) return symantecDLPJ;

    // Digital Guardian — needs rule_name + operation (copy|print|email) + classification
    const digitalGuardianJ = ((K.has("dg_rule")||K.has("rule_name"))&&(K.has("classification")||K.has("operation"))) && (NG.has(7501164)||NG.has(6580063)) ? parseDigitalGuardianJson(obj) : null; /*key*/ /*lit:rule_name,dg_rule*/
    if (digitalGuardianJ) return digitalGuardianJ;

    // Nightfall AI — needs finding_id (NF-*) + detector + confidence (VERY_LIKELY|LIKELY)
    const nightfallJ = ((K.has("finding_id")||K.has("nightfall_finding"))&&(K.has("confidence")||K.has("detector"))) && (NG.has(7235117)||NG.has(7235943)) ? parseNightfallJson(obj) : null; /*key*/ /*lit:nf-,nightfall_finding*/
    if (nightfallJ) return nightfallJ;

    // QNAP NAS — needs nas_model + action (login|file|share) + result
    const qnapJ = ((K.has("nas_model")||K.has("qnap_device"))&&(K.has("action")||K.has("app"))) && (NG.has(7233907)||NG.has(7433825)) ? parseQNAPJson(obj) : null; /*key*/ /*lit:nas_model,qnap_device*/
    if (qnapJ) return qnapJ;

    // Synology NAS — needs dsm_version + action (login|file|share) + result
    const synologyJ = ((K.has("dsm_version")||K.has("synology_device"))&&(K.has("action")||K.has("app"))) && (NG.has(6583149)||NG.has(7567726)) ? parseSynologyJson(obj) : null; /*key*/ /*lit:dsm_version,synology_device*/
    if (synologyJ) return synologyJ;

    // ── Batch 80 JSON parsers — Zerto DR, Arcserve, Backup Exec, Druva inSync, Egnyte ─────────────

    // Zerto DR — needs vpg_name + event (VPG_*|rpo*) + alert_type
    const zertoJ = ((K.has("vpg_name")||K.has("zerto_event"))&&(K.has("alert_type")||K.has("event"))) && (NG.has(7762023)||NG.has(8021362)) ? parseZertoJson(obj) : null; /*key*/ /*lit:vpg_name,zerto_event*/
    if (zertoJ) return zertoJ;

    // Arcserve Backup — needs job_id + job_type (backup|restore) + status
    const arcserveJ = ((K.has("arcserve_job_id")||K.has("job_id"))&&(K.has("job_type")||K.has("status"))) && (NG.has(6975330)||NG.has(6386275)) ? parseArcserveJson(obj) : null; /*key*/ /*lit:job_id,arcserve_job_id*/
    if (arcserveJ) return arcserveJ;

    // Veritas Backup Exec — needs job_name + status (FAILED|COMPLETED|CANCELLED)
    const backupExecJ = ((K.has("backup_exec_job")||K.has("job_name"))&&(K.has("backup_exec_version")||K.has("status"))) && (NG.has(6975330)||NG.has(6447459)) ? parseBackupExecJson(obj) : null; /*key*/ /*lit:job_name,backup_exec_job*/
    if (backupExecJ) return backupExecJ;

    // Druva inSync — needs event (BACKUP_*) + device_name|user
    const druvaJ = ((K.has("device_name")||K.has("user"))&&(K.has("druva_event")||K.has("event"))) && (NG.has(6649445)||NG.has(6447459)||NG.has(6582901)) ? parseDruvaInSyncJson(obj) : null; /*key*/ /*lit:event,backup,druva_event*/
    if (druvaJ) return druvaJ;

    // Egnyte — needs action (permission|download|delete|share|upload) + path + user
    const egnyteJ = ((K.has("path")||K.has("user"))&&(K.has("action")||K.has("egnyte_action"))) && (NG.has(6382452)||NG.has(6645614)) ? parseEgnyteJson(obj) : null; /*key*/ /*lit:action,egnyte_action*/
    if (egnyteJ) return egnyteJ;

    // ── Batch 79 JSON parsers — Cisco AnyConnect, FortiClient VPN, Check Point VPN, Citrix, ZeroTier

    // Cisco AnyConnect VPN — needs action (VPN_session_*) + client_ip|ClientAddress
    const anyConnectJ = ((K.has("ClientAddress")||K.has("client_ip"))&&(K.has("action")||K.has("anyconnect_action"))) && (NG.has(6382452)||NG.has(6385273)) ? parseCiscoAnyConnectJson(obj) : null; /*key*/ /*lit:action,anyconnect_action*/
    if (anyConnectJ) return anyConnectJ;

    // FortiClient VPN — needs vpntype|tunnel_type (ssl|ipsec) + action + srcip
    const fortiClientVPNJ = ((K.has("forticlient_vpn")||K.has("tunnel_type")||K.has("vpntype"))&&(K.has("action")||K.has("srcip"))) && (NG.has(7762030)||NG.has(7632238)||NG.has(6713202)) ? parseFortiClientVPNJson(obj) : null; /*key*/ /*lit:vpntype,tunnel_type,forticlient_vpn*/
    if (fortiClientVPNJ) return fortiClientVPNJ;

    // Check Point VPN — needs product=VPN-1 + message (IKE*) + method (IKEv2)
    const cpVPNJ = ((K.has("checkpoint_vpn")||K.has("product")||K.has("vpn_method"))&&(K.has("message")||K.has("method"))) && (NG.has(7369327)||NG.has(6514789)||NG.has(7762030)) ? parseCheckPointVPNJson(obj) : null; /*key*/ /*lit:product,checkpoint_vpn,vpn_method*/
    if (cpVPNJ) return cpVPNJ;

    // Citrix Gateway — needs vserver + action (LOGIN_PASS|LOGIN_FAIL|LOGOUT) + clientip
    const citrixGatewayJ = ((K.has("citrix_gateway_event")||K.has("vserver"))&&(K.has("action")||K.has("clientip"))) && (NG.has(7762789)||NG.has(6515060)) ? parseCitrixGatewayJson(obj) : null; /*key*/ /*lit:vserver,citrix_gateway_event*/
    if (citrixGatewayJ) return citrixGatewayJ;

    // ZeroTier SDN — needs network_id + member_id + action
    const zeroTierJ = ((K.has("member_id")||K.has("zerotier_member"))&&(K.has("network_id")||K.has("zerotier_network"))&&K.has("action")) && (NG.has(7234932)||NG.has(8021362)) ? parseZeroTierJson(obj) : null; /*key*/ /*lit:network_id,zerotier_network*/
    if (zeroTierJ) return zeroTierJ;

    // ── Batch 78 JSON parsers — Kyverno, KubeHunter, Linkerd, SPIRE, KubeScore ─────────────────────

    // Kyverno policy engine — needs policy + action (blocked|allowed) + resource object
    const kyvernoJ = ((K.has("kyverno_policy")||K.has("policy"))&&(K.has("action")||K.has("rule"))) && (NG.has(7368556)||NG.has(7043446)) ? parseKyvernoJson(obj) : null; /*key*/ /*lit:policy,kyverno_policy*/
    if (kyvernoJ) return kyvernoJ;
      return undefined;
    };
    if (R[39] === 1) { const r = _part39(); if (r !== undefined) return r; }
    const _part40 = (): NormalizedLog | null | undefined => {

    // KubeHunter K8s pentesting — needs vulnerability + severity + category (privilege|exposure)
    const kubeHunterJ = ((K.has("kube_hunter_vuln")||K.has("vulnerability"))&&(K.has("category")||K.has("severity"))) && (NG.has(7763308)||NG.has(7042402)) ? parseKubeHunterJson(obj) : null; /*key*/ /*lit:vulnerability,kube_hunter_vuln*/
    if (kubeHunterJ) return kubeHunterJ;

    // Linkerd service mesh — needs direction (inbound|outbound) + tls.client_id + response_http_status_code
    const linkerdJ = ((K.has("response_http_status_code")||K.has("tls"))&&(K.has("direction")||K.has("linkerd_proxy"))) && (NG.has(6580594)||NG.has(7104878)) ? parseLinkerdJson(obj) : null; /*key*/ /*lit:direction,linkerd_proxy*/
    if (linkerdJ) return linkerdJ;

    // SPIRE SPIFFE — needs trust_domain + spiffe_id (spiffe://*) + action
    const spireJ = ((K.has("spiffe_id")||K.has("trust_domain"))&&(K.has("action")||K.has("spire_action"))) && (NG.has(7631477)||NG.has(7565417)) ? parseSpireJson(obj) : null; /*key*/ /*lit:trust_domain,spiffe_id*/
    if (spireJ) return spireJ;

    // KubeScore security scoring — needs object_name + checks[] array with grade values
    const kubeScoreJ = (K.has("checks")&&(K.has("kube_score_name")||K.has("object_name"))) && (NG.has(7299690)||NG.has(7042402)) ? parseKubeScoreJson(obj) : null; /*key*/ /*lit:object_name,kube_score_name*/
    if (kubeScoreJ) return kubeScoreJ;

    // ── Batch 77 JSON parsers — Fluentd, Fluent Bit, Logstash, Telegraf, Apache NiFi ─────────────

    // Fluentd log collector — needs plugin_id + type (elasticsearch|kafka|s3) + level
    const fluentdJ = ((K.has("fluentd_worker")||K.has("plugin_id"))&&(K.has("level")||K.has("type"))) && (NG.has(7367797)||NG.has(6712437)) ? parseFluentdJson(obj) : null; /*key*/ /*lit:plugin_id,fluentd_worker*/
    if (fluentdJ) return fluentdJ;

    // Fluent Bit log processor — needs fluent_bit_version + name + level
    const fluentBitJ = ((K.has("fluent_bit_version")||K.has("fluentbit_version"))&&(K.has("level")||K.has("name"))) && (NG.has(6712437)) ? parseFluentBitJson(obj) : null; /*key*/ /*lit:fluent_bit_version,fluentbit_version*/
    if (fluentBitJ) return fluentBitJ;

    // Logstash pipeline — needs logstash.version|pipeline.id + plugin.id + plugin.type
    const logstashJ = ((K.has("plugin.id")||K.has("plugin.type"))&&(K.has("logstash.version")||K.has("logstash_version")||K.has("pipeline.id"))) ? parseLogstashJson(obj) : null; /*key*/
    if (logstashJ) return logstashJ;

    // Telegraf metrics agent — needs telegraf_version + metric|measurement
    const telegrafJ = ((K.has("agent_version")||K.has("telegraf_version"))&&(K.has("measurement")||K.has("metric"))) && (NG.has(7628140)||NG.has(6383461)) ? parseTelegrafJson(obj) : null; /*key*/ /*lit:telegraf_version,agent_version*/
    if (telegrafJ) return telegrafJ;

    // Apache NiFi — needs nifiVersion|bulletinId + componentType|componentId
    const nifiJ = ((K.has("componentId")||K.has("componentType"))&&(K.has("bulletinId")||K.has("nifiVersion")||K.has("nifi_version"))) && (NG.has(7235942)||NG.has(6452588)) ? parseApacheNiFiJson(obj) : null; /*key*/ /*lit:nifiversion,nifi_version,bulletinid*/
    if (nifiJ) return nifiJ;

    // ── Batch 76 JSON parsers — Cuckoo, TheHive, ANY.RUN, Hybrid Analysis, Cortex XSOAR ───────────

    // Cuckoo Sandbox — needs task_id + malscore|info.score + malfamily|verdict
    const cuckooJ = ((K.has("cuckoo_task_id")||K.has("task_id"))&&(K.has("info")||K.has("malscore")||K.has("verdict"))) && (NG.has(7627123)||NG.has(6518115)) ? parseCuckooJson(obj) : null; /*key*/ /*lit:task_id,cuckoo_task_id*/
    if (cuckooJ) return cuckooJ;

    // TheHive SOAR — needs id (THV-*) + severity + tlp + status
    const theHiveJ = ((K.has("id")||K.has("thehive_id"))&&(K.has("severity")||K.has("tlp"))) && (NG.has(7628918)||NG.has(7628901)) ? parseTheHiveJson(obj) : null; /*key*/ /*lit:thv-,thehive_id*/
    if (theHiveJ) return theHiveJ;

    // ANY.RUN — needs taskId (AR-*) + verdict + score
    const anyRunJ = ((K.has("anyrun_task_id")||K.has("taskId"))&&(K.has("score")||K.has("verdict"))) && (NG.has(6386221)||NG.has(6385273)) ? parseAnyRunJson(obj) : null; /*key*/ /*lit:ar-,anyrun_task_id*/
    if (anyRunJ) return anyRunJ;

    // Hybrid Analysis — needs threat_score + verdict|vx_family
    const hybridAnalysisJ = ((K.has("hybrid_analysis_score")||K.has("threat_score"))&&(K.has("verdict")||K.has("vx_family"))) && (NG.has(7628914)||NG.has(6846818)) ? parseHybridAnalysisJson(obj) : null; /*key*/ /*lit:threat_score,hybrid_analysis_score*/
    if (hybridAnalysisJ) return hybridAnalysisJ;

    // Cortex XSOAR — needs id (XSOAR-*) + severity + playbookId
    const cortexXSOARJ = ((K.has("id")||K.has("xsoar_incident_id"))&&(K.has("playbookId")||K.has("severity"))) && (NG.has(7893871)) ? parseCortexXSOARJson(obj) : null; /*key*/ /*lit:xsoar-,xsoar_incident_id*/
    if (cortexXSOARJ) return cortexXSOARJ;

    // ── Batch 75 JSON parsers — Cowrie, OpenCanary, Glastopf, T-Pot, Vector ───────────────────────

    // Cowrie honeypot — needs eventid (cowrie.*) + src_ip + sensor
    const cowrieJ = (K.has("eventid")&&(K.has("sensor")||K.has("src_ip"))) && (NG.has(6516599)) ? parseCowrieJson(obj) : null; /*key*/ /*lit:cowrie.*/
    if (cowrieJ) return cowrieJ;

    // Thinkst OpenCanary — needs logtype (numeric) + node_id + src_host
    const openCanaryJ = ((K.has("logtype")||K.has("opencanary_logtype"))&&(K.has("node_id")||K.has("opencanary_sensor"))) && (NG.has(7237476)||NG.has(7303269)) ? parseOpenCanaryJson(obj) : null; /*key*/ /*lit:node_id,opencanary_sensor*/
    if (openCanaryJ) return openCanaryJ;

    // T-Pot honeypot platform — needs sensor + type (honeytrap|dionaea|heralding) + src_ip
    const tpotJ = ((K.has("sensor")||K.has("tpot_sensor"))&&(K.has("honeypot_type")||K.has("type"))) && (NG.has(7562606)||NG.has(7630959)) ? parseTPotJson(obj) : null; /*key*/ /*lit:sensor,tpot_sensor*/
    if (tpotJ) return tpotJ;

    // Vector pipeline — needs component_id + vector_version|component_type
    const vectorJ = ((K.has("component_type")||K.has("vector_version"))&&(K.has("component_id")||K.has("pipeline_id"))) && (NG.has(6516589)||NG.has(7367024)) ? parseVectorPipelineJson(obj) : null; /*key*/ /*lit:component_id,pipeline_id*/
    if (vectorJ) return vectorJ;

    // Glastopf web honeypot — needs attack_type + sensor
    const glastopfJ = ((K.has("glastopf_sensor")||K.has("sensor"))&&(K.has("attack_type")||K.has("glastopf_type"))) && (NG.has(6386804)||NG.has(6777953)) ? parseGlastopfJson(obj) : null; /*key*/ /*lit:attack_type,glastopf_type*/
    if (glastopfJ) return glastopfJ;

    // ── Batch 74 JSON parsers — Red Canary, Expel, Deepwatch, ConnectWise SIEM, BlueVoyant ──────────

    // Red Canary MDR — needs id (RC-*) + headline + severity + endpoint object
    const redCanaryJ = ((K.has("classification")||K.has("headline"))&&(K.has("id")||K.has("rc_detection_id"))) && (NG.has(7496493)||NG.has(7496543)) ? parseRedCanaryJson(obj) : null; /*key*/ /*lit:rc-,rc_detection_id*/
    if (redCanaryJ) return redCanaryJ;

    // Expel Managed Security — needs id (EXP-*) + status + risk_level
    const expelJ = ((K.has("expel_investigation_id")||K.has("id"))&&(K.has("risk_level")||K.has("status"))) && (NG.has(6649968)) ? parseExpelJson(obj) : null; /*key*/ /*lit:exp-,expel_investigation_id*/
    if (expelJ) return expelJ;

    // Deepwatch MDR — needs event_id (DW-*) + threat_name + severity + tactic
    const deepwatchJ = ((K.has("dw_threat")||K.has("event_id"))&&(K.has("severity")||K.has("threat_name"))) && (NG.has(6584109)||NG.has(6584159)) ? parseDeepwatchJson(obj) : null; /*key*/ /*lit:dw-,dw_threat*/
    if (deepwatchJ) return deepwatchJ;

    // ConnectWise SIEM (Perch) — needs id (CW-*) + indicator_type + severity + signature
    const cwSiemJ = ((K.has("indicator_type")||K.has("signature"))&&(K.has("id")||K.has("perch_alert_id"))) && (NG.has(6518573)||NG.has(7366002)) ? parseConnectWiseSIEMJson(obj) : null; /*key*/ /*lit:cw-,perch_alert_id*/
    if (cwSiemJ) return cwSiemJ;

    // BlueVoyant Cyber MDR — needs incident_id (BV-*) + type + severity + campaign
    const blueVoyantJ = ((K.has("bv_incident_id")||K.has("incident_id"))&&(K.has("severity")||K.has("type"))) && (NG.has(6452781)||NG.has(6452831)) ? parseBlueVoyantJson(obj) : null; /*key*/ /*lit:bv-,bv_incident_id*/
    if (blueVoyantJ) return blueVoyantJ;

    // ── Batch 73 JSON parsers — Stellar Cyber, Hunters.ai, Code42 Incydr, ThreatConnect, Arctic Wolf

    // Stellar Cyber Open XDR — needs alert_id (SC-*) + xdr_kill_chain + score + tactic
    const stellarCyberJB52235 = ((K.has("fidelity")||K.has("kill_chain_stage"))&&(K.has("stellar_version")||K.has("story_id")||K.has("xdr_event_type"))) && (NG.has(7566437)||NG.has(7890034)||NG.has(7566447)) ? parseStellarCyberJson(obj) : null; /*key*/ /*lit:stellar_version,xdr_event_type,story_id*/
    if (stellarCyberJB52235) return stellarCyberJB52235;

    // Hunters.ai SOC Platform — needs lead_id (HNT-*) + rule + severity + entity
    const huntersJ = ((K.has("hunter_rule")||K.has("lead_id"))&&(K.has("rule")||K.has("severity"))) && (NG.has(6844020)||NG.has(6845806)) ? parseHuntersJson(obj) : null; /*key*/ /*lit:hnt-,hunter_rule*/
    if (huntersJ) return huntersJ;

    // Code42 Incydr — needs eventId (C42-*) + type + riskScore + file.fileName
    const code42J = ((K.has("eventId")||K.has("riskScore"))&&(K.has("file")||K.has("type"))) && (NG.has(6501426)||NG.has(7498099)) ? parseCode42IncydrJson(obj) : null; /*key*/ /*lit:c42-,riskscore*/
    if (code42J) return code42J;

    // ThreatConnect — needs id (TC-*) + summary + rating + confidence
    const threatConnectJ = ((K.has("id")||K.has("threatAssessRating"))&&(K.has("summary")||K.has("type"))) && (NG.has(7627565)||NG.has(7628914)) ? parseThreatConnectJson(obj) : null; /*key*/ /*lit:tc-,threatassessrating*/
    if (threatConnectJ) return threatConnectJ;

    // Arctic Wolf Networks MDR — needs observation_id (AW-*) + severity + tactic
    const arcticWolfJ = ((K.has("mdr_alert")||K.has("observation_id"))&&(K.has("severity")||K.has("tactic"))) && (NG.has(6387501)||NG.has(7169138)) ? parseArcticWolfJson(obj) : null; /*key*/ /*lit:aw-,mdr_alert*/
    if (arcticWolfJ) return arcticWolfJ;

    // (Round 281) Batch 29 moved ABOVE the Batch 70-72 SIEM/ITSM alert batches:
    // several of those gates accept the generic {alertId, severity, status} shape
    // and stole Microsoft cloud-security records (MCAS et al) that these
    // SPECIFIC parsers own. Specific-vendor gates must run before generic-shape ones.
    // ── Batch 29 JSON parsers — Microsoft Cloud Security Products ──────────

    // MCAS alert JSON — needs activityId/alertId + severity + user.userName/policyId
    const mcasAlert = ((K.has("activityId")||K.has("alertId"))&&(K.has("IP")||K.has("resolveTime")||K.has("user"))&&(K.has("severity")||K.has("status"))) && (NG.has(6382452)||NG.has(6384741)) ? parseMCASAlert(obj) : null; /*key*/ /*lit:activityid,alertid*/
    if (mcasAlert) return mcasAlert;
      return undefined;
    };
    if (R[40] === 1) { const r = _part40(); if (r !== undefined) return r; }
    const _part41 = (): NormalizedLog | null | undefined => {

    // M365 Defender incident JSON — needs incidentId(number) + displayName + severity
    const m365DefenderIncident = (K.has("displayName")&&(K.has("alertId")||K.has("incidentId"))&&(K.has("classification")||K.has("determination")||K.has("status"))) && (NG.has(6909539)||NG.has(6384741)) ? parseM365DefenderIncident(obj) : null; /*key*/ /*lit:incidentid,alertid*/
    if (m365DefenderIncident) return m365DefenderIncident;

    // Microsoft Purview DLP JSON — needs Operation=DlpRuleMatch + PolicyName
    const purviewDLP = (K.has("PolicyName")&&K.has("Operation")) ? parseMicrosoftPurview(obj) : null; /*key*/
    if (purviewDLP) return purviewDLP;

    // Entra ID Protection risk detection JSON — needs riskEventType + riskLevel + userPrincipalName
    const entraIDProtection = (K.has("riskEventType")&&K.has("riskLevel")&&(K.has("userId")||K.has("userPrincipalName"))) ? parseEntraIDProtection(obj) : null; /*key*/
    if (entraIDProtection) return entraIDProtection;

    // SharePoint Online audit JSON — needs Workload=SharePoint/OneDrive + Operation + ObjectId
    const sharePointAudit = (K.has("ObjectId")&&K.has("Workload")&&(K.has("UserId")||K.has("userPrincipalName"))) && (NG.has(7563361)||NG.has(7302757)) ? parseSharePointAudit(obj) : null; /*key*/ /*lit:sharepoint,onedrive*/
    if (sharePointAudit) return sharePointAudit;

    // Exchange Online Protection alert JSON — needs MessageId/NetworkMessageId + SenderAddress + ThreatName
    const eopAlert = (K.has("SenderAddress")&&(K.has("DeliveryAction")||K.has("LatestDeliveryLocation"))&&(K.has("MessageId")||K.has("NetworkMessageId"))) && (NG.has(7169395)||NG.has(7234932)) ? parseEOPAlert(obj) : null; /*key*/ /*lit:messageid,networkmessageid*/
    if (eopAlert) return eopAlert;

    // Azure Logic Apps audit JSON — needs resourceId with WORKFLOWS + operationName
    const azureLogicApps = (K.has("resourceId")&&K.has("operationName")&&(K.has("level")||K.has("status"))) ? parseAzureLogicApps(obj) : null; /*key*/
    if (azureLogicApps) return azureLogicApps;

    // Power Platform audit JSON — needs Workload=MicrosoftFlow/PowerApps + Operation + UserId
    const powerPlatformAudit = (K.has("Workload")&&(K.has("UserId")||K.has("userPrincipalName"))&&K.has("Operation")) ? parsePowerPlatformAudit(obj) : null; /*key*/
    if (powerPlatformAudit) return powerPlatformAudit;


    // ── Batch 72 JSON parsers — Splunk ES, Defender XDR, SentinelOne, Trellix ─────────────────────

    // Splunk ES notable event — needs notable_id (SA-ThreatIntel-*) + search_name + risk_score
    const splunkESJ = ((K.has("event_id")||K.has("notableId")||K.has("notable_id"))&&(K.has("rule")||K.has("searchName")||K.has("search_name"))) ? parseSplunkESJson(obj) : null; /*key*/
    if (splunkESJ) return splunkESJ;
      return undefined;
    };
    if (R[41] === 1) { const r = _part41(); if (r !== undefined) return r; }
    const _part42 = (): NormalizedLog | null | undefined => {

    // Microsoft Defender XDR — needs id (da*) + title + severity + mitreTechniques
    const defenderXDRJ = parseMSDefenderXDRJson(obj);
    if (defenderXDRJ) return defenderXDRJ;

    // SentinelOne — needs threatInfo.threatId (S1-THREAT-*) + threatName + confidenceLevel
    const s1J = parseSentinelOneJson(obj);
    if (s1J) return s1J;
      return undefined;
    };
    if (R[42] === 1) { const r = _part42(); if (r !== undefined) return r; }
    const _part43 = (): NormalizedLog | null | undefined => {

    // Trellix (McAfee ePO) — needs event_id (TRELLIX-*) + threat_name + severity
    const trellixJ = ((K.has("AnalyzerName")||K.has("EventID")||K.has("eventId")||K.has("event_id"))&&(K.has("ThreatName")||K.has("name")||K.has("threatName")||K.has("threat_name"))) ? parseTrellixJson(obj) : null; /*key*/
    if (trellixJ) return trellixJ;

    // ── Batch 71 JSON parsers — Elastic Security, QRadar, Exabeam, Securonix ─────────────────────

    // Elastic Security — needs kibana.alert.rule.name + kibana.alert.severity + risk_score
    const elasticSecJ = ((K.has("kibana.alert.rule.name")||K.has("kibana.alert.severity")||K.has("rule")||K.has("severity")||K.has("signal"))) ? parseElasticSecurityJson(obj) : null; /*key*/
    if (elasticSecJ) return elasticSecJ;

    // IBM QRadar offense — needs id + magnitude + description + categories
    const qradarJ = ((K.has("description")||K.has("event_name"))&&(K.has("categories")||K.has("category")||K.has("magnitude"))&&(K.has("id")||K.has("offense_id"))) ? parseIBMQRadarJson(obj) : null; /*key*/
    if (qradarJ) return qradarJ;

    // Exabeam UEBA — needs rule + user + risk_score + session_id (EXA-)
    const exabeamJB52283 = ((K.has("anomaly_type")||K.has("sequence_id"))&&(K.has("exabeam_version")||K.has("risk_score")||K.has("session_id"))) && (NG.has(6649953)||NG.has(7562611)||NG.has(7498099)) ? parseExabeamJson(obj) : null; /*key*/ /*lit:exabeam_version,session_id,risk_score*/
    if (exabeamJB52283) return exabeamJB52283;

    // Securonix UEBA — needs threat_model + user + risk_score + spotter_id (SEC-)
    const securonixJ = ((K.has("rule")||K.has("threatModel")||K.has("threat_model"))&&(K.has("user")||K.has("username"))) ? parseSecuronixJson(obj) : null; /*key*/
    if (securonixJ) return securonixJ;

    // ── Batch 70 JSON parsers — ServiceNow, PagerDuty, Opsgenie ─────────────────────────────────

    // ServiceNow ITSM — needs event (IncidentCreated etc.) + incident_id (INC*) + priority
    const snowJ = ((K.has("assigned_to")||K.has("assignment_group")||K.has("incident_id")||K.has("number")||K.has("sys_id"))&&(K.has("event")||K.has("eventType")||K.has("type"))) ? parseServiceNowJson(obj) : null; /*key*/
    if (snowJ) return snowJ;
      return undefined;
    };
    if (R[43] === 1) { const r = _part43(); if (r !== undefined) return r; }
    const _part44 = (): NormalizedLog | null | undefined => {

    // PagerDuty — needs event.data.id + event_type (trigger/resolve etc.) + urgency
    const pdJ = parsePagerDutyJson(obj);
    if (pdJ) return pdJ;

    // Opsgenie — needs action (Create/Acknowledge) + alert.alertId + priority (P1-P5)
    const opsgenieJ = parseOpsGenieJson(obj);
    if (opsgenieJ) return opsgenieJ;
      return undefined;
    };
    if (R[44] === 1) { const r = _part44(); if (r !== undefined) return r; }
    const _part45 = (): NormalizedLog | null | undefined => {

    // ── Batch 69 JSON parsers — HashiCorp Vault, CyberArk EPM, AWS Secrets, Azure KV ────────────

    // HashiCorp Vault — needs request.operation|path + auth.display_name + time
    const vaultJ = ((K.has("auth")||K.has("request"))) ? parseHashiCorpVaultJson(obj) : null; /*key*/
    if (vaultJ) return vaultJ;

    // CyberArk EPM — needs event (Elevation*) + user + agent_id (EPM-)
    const epmJ = ((K.has("user")||K.has("username"))&&(K.has("event")||K.has("eventType"))) ? parseCyberArkEPMJson(obj) : null; /*key*/
    if (epmJ) return epmJ;

    // AWS Secrets Manager — needs eventName (GetSecretValue etc.) + requestParameters.secretId
    const awsSecretsJ = (K.has("requestParameters")&&(K.has("eventSource")||K.has("event_source"))&&(K.has("eventName")||K.has("event_name"))) ? parseAWSSecretsManagerJson(obj) : null; /*key*/
    if (awsSecretsJ) return awsSecretsJ;

    // Azure Key Vault — needs operationName (SecretGet etc.) + properties.vaultName
    const azureKVJ = (K.has("resultType")&&(K.has("callerIpAddress")||K.has("resourceId"))&&K.has("operationName")) ? parseAzureKeyVaultJson(obj) : null; /*key*/
    if (azureKVJ) return azureKVJ;

    // ── Batch 68 JSON parsers — Cisco IOS, Arista EOS, PowerScale, ONTAP ────────────────────────

    // Cisco IOS/IOS-XE — needs facility (SEC_LOGIN/LINEPROTO etc.) + mnemonic
    const ciscoIOSJ = ((K.has("Facility")||K.has("facility"))&&(K.has("Mnemonic")||K.has("mnemonic"))) ? parseCiscoIOSJson(obj) : null; /*key*/
    if (ciscoIOSJ) return ciscoIOSJ;

    // Arista EOS — needs facility + mnemonic + arista/eos/CVP context
    const aristaEOSJB52329 = ((K.has("eos_version")||K.has("mlag_id")||K.has("vxlan_vni"))&&(K.has("bgp_peer")||K.has("interface"))) && (NG.has(6647667)||NG.has(7171169)||NG.has(7764076)) ? parseAristaEOSJson(obj) : null; /*key*/ /*lit:eos_version,mlag_id,vxlan_vni*/
    if (aristaEOSJB52329) return aristaEOSJB52329;

    // Dell EMC PowerScale — needs audit_type + event + path=/ifs/ + client_ip
    const powerScaleJ = ((K.has("auditType")||K.has("audit_type"))&&(K.has("event")||K.has("operation"))) ? parseDellEMCPowerScaleJson(obj) : null; /*key*/
    if (powerScaleJ) return powerScaleJ;

    // NetApp ONTAP — needs sv_type + event + path=/vol/ + client_ip
    const ontapJ = (K.has("path")&&(K.has("event")||K.has("operation"))) ? parseNetAppONTAPJson(obj) : null; /*key*/
    if (ontapJ) return ontapJ;

    // ── Batch 67 JSON parsers — VMware vSphere, HPE Aruba ────────────────────────────────────────

    // VMware vSphere/vCenter — needs event (vim.*|UserLogged*|LoginFail*) + vm/host
    const vSphereJ = ((K.has("event")||K.has("eventType")||K.has("type"))) ? parseVMwarevSphereJson(obj) : null; /*key*/
    if (vSphereJ) return vSphereJ;

    // HPE Aruba / ClearPass — needs event (RadiusAuth*) + mac + nas_ip/ssid
    const arubaJ = ((K.has("auth_method")||K.has("radius_server"))&&(K.has("aruba_version")||K.has("client_mac")||K.has("ssid"))) && (NG.has(6386293)||NG.has(6515817)||NG.has(7566185)) ? parseHPEArubaJson(obj) : null; /*key*/ /*lit:aruba_version,client_mac,ssid*/
    if (arubaJ) return arubaJ;

    // ── Batch 66 JSON parsers — Claroty, Dragos, Armis, NetBackup, Commvault ─────────────────────

    // Claroty ICS/OT — needs asset + zone + AlertType + protocol (OT context)
    const clarotyJ = (K.has("asset")&&(K.has("AlertType")||K.has("alert_type")||K.has("event"))) ? parseClarotyJson(obj) : null; /*key*/
    if (clarotyJ) return clarotyJ;

    // Dragos ICS/OT — needs activity_group + indicator_type + confidence
    const dragosJ = ((K.has("activity_group")||K.has("detection_quad")||K.has("icsAlert")||K.has("indicator_type"))&&(K.has("asset")||K.has("ip")||K.has("source_ip")||K.has("src_ip"))) ? parseDragosJson(obj) : null; /*key*/
    if (dragosJ) return dragosJ;

    // Veritas NetBackup — needs job_id + client + policy + status + exit_code
    const netBackupJ = ((K.has("jobId")||K.has("job_id"))&&K.has("policy")) ? parseVeritasNetBackupJson(obj) : null; /*key*/
    if (netBackupJ) return netBackupJ;

    // Commvault — needs job_id (CV-) + subclient + operation + bytes_transferred
    const commvaultJ = ((K.has("jobId")||K.has("job_id"))&&(K.has("operation")||K.has("operationType"))) ? parseCommvaultJson(obj) : null; /*key*/
    if (commvaultJ) return commvaultJ;

    // ── Batch 65 JSON parsers — Tenable.ot, ForeScout, Shodan ────────────────────────────────────

    // Tenable.ot OT — needs asset + ip + cve + severity + vendor + protocol
    const tenableOTJ = ((K.has("asset")||K.has("ip"))&&(K.has("protocol")||K.has("vendor"))&&(K.has("cve")||K.has("protocol")||K.has("vendor"))) ? parseTenableOTJson(obj) : null; /*key*/
    if (tenableOTJ) return tenableOTJ;

    // ForeScout NAC — needs event + mac + ip + policy + reason
    const foreScoutJ = (K.has("mac")&&K.has("event")) ? parseForeScoutJson(obj) : null; /*key*/
    if (foreScoutJ) return foreScoutJ;

    // Shodan Alerts — needs alert_id + ip_str + port + vulns
    const shodanJ = ((K.has("ip_str")||K.has("shodan")||K.has("source")||K.has("vendor"))) ? parseShodanAlertJson(obj) : null; /*key*/
    if (shodanJ) return shodanJ;
      return undefined;
    };
    if (R[45] === 1) { const r = _part45(); if (r !== undefined) return r; }
    const _part46 = (): NormalizedLog | null | undefined => {

    // ── Batch 64 JSON parsers — Zeek, RSA NetWitness ─────────────────────────────────────────────

    // Zeek conn/http/dns log — needs uid + ts (unix float) + id.orig_h + id.resp_h
    const zeekJ = parseZeekJson(obj);
    if (zeekJ) return zeekJ;

    // RSA NetWitness — needs device_class + alert_name + source_ip + score
    const rsaNWJ = ((K.has("alertName")||K.has("alert_name")||K.has("deviceClass")||K.has("device_class")||K.has("rule_name"))&&(K.has("decoder_source")||K.has("meta")||K.has("netwitness")||K.has("nwe_callback_id")||K.has("session_id"))&&(K.has("session_id")||K.has("source_ip")||K.has("src_ip"))) ? parseRSANetWitnessJson(obj) : null; /*key*/
    if (rsaNWJ) return rsaNWJ;

    // ── Batch 63 JSON parsers — Kubernetes Audit, containerd, Istio, Aqua Security ──────────────

    // K8s Audit — needs kind=Event + verb + objectRef.resource + user.username
    const kubeAuditJ = (K.has("verb")) ? parseKubeAuditJson(obj) : null; /*key*/
    if (kubeAuditJ) return kubeAuditJ;

    // containerd — needs topic starting /tasks/ or /containers/ + container id
    const containerdJ = parseContainerdJson(obj);
    if (containerdJ) return containerdJ;

    // Istio — needs response_code + method + destination_workload
    const istioJ = ((K.has("destination_workload")||K.has("dst_workload")||K.has("upstream_cluster"))&&(K.has("method")||K.has("request_method")||K.has("responseCode")||K.has("response_code"))) ? parseIstioJson(obj) : null; /*key*/
    if (istioJ) return istioJ;

    // Aqua Security — needs category (runtime/network/drift) + container_id + image + action
    const aquaSecJ = ((K.has("containerId")||K.has("container_id")||K.has("image")||K.has("image_name"))) ? parseAquaSecurityJson(obj) : null; /*key*/
    if (aquaSecJ) return aquaSecJ;

    // ── Batch 62 JSON parsers — AWS S3, Azure Blob, Databricks, Snowflake, Redshift ──────────────

    // AWS S3 CloudTrail — needs eventSource=s3.amazonaws.com + eventName (GetObject etc.)
    const awsS3J = (K.has("eventName")) ? parseAWSS3Json(obj) : null; /*key*/
    if (awsS3J) return awsS3J;

    // Azure Blob Storage — needs category=StorageRead/Write/Delete + operationName (GetBlob etc.)
    const azureBlobJ = parseAzureBlobJson(obj);
    if (azureBlobJ) return azureBlobJ;
      return undefined;
    };
    if (R[46] === 1) { const r = _part46(); if (r !== undefined) return r; }
    const _part47 = (): NormalizedLog | null | undefined => {

    // Databricks audit — needs workspaceId + serviceName + actionName
    const databricksJ = ((K.has("serviceName")||K.has("service_name")||K.has("workspaceId")||K.has("workspace_id"))&&(K.has("actionName")||K.has("action_name")||K.has("event")||K.has("requestParams"))) ? parseDatabricksJson(obj) : null; /*key*/
    if (databricksJ) return databricksJ;

    // Redshift audit — needs clusterIdentifier + database + username + queryType
    const redshiftJ = ((K.has("cluster")||K.has("clusterIdentifier")||K.has("cluster_identifier")||K.has("database")||K.has("databaseName"))&&(K.has("query")||K.has("queryType")||K.has("username"))) ? parseRedshiftJson(obj) : null; /*key*/
    if (redshiftJ) return redshiftJ;

    // ── Batch 61 JSON parsers — Zendesk, Confluence, Bitbucket, AWS IAM, Zoom ────────────────────

    // Zendesk — needs ticket.id + requester.email + priority + subject
    const zendeskJB52431 = ((K.has("channel")||K.has("satisfaction_rating"))&&(K.has("assignee_id")||K.has("ticket_id")||K.has("zendesk_version"))) && (NG.has(8021358)||NG.has(7629155)||NG.has(6386547)) ? parseZendeskJson(obj) : null; /*key*/ /*lit:zendesk_version,ticket_id,assignee_id*/
    if (zendeskJB52431) return zendeskJB52431;

    // Confluence — needs type/eventType + author + spaceKey + page/content
    const confluenceJ = ((K.has("content")||K.has("page")||K.has("space")||K.has("spaceKey"))) ? parseConfluenceJson(obj) : null; /*key*/
    if (confluenceJ) return confluenceJ;

    // Bitbucket webhook — needs event_type (repo:push etc.) + actor + repository
    const bitbucketJ = ((K.has("pullrequest")||K.has("repo")||K.has("repository"))&&(K.has("actor")||K.has("eventType")||K.has("event_key")||K.has("event_type")||K.has("user"))) ? parseBitbucketJson(obj) : null; /*key*/
    if (bitbucketJ) return bitbucketJ;
      return undefined;
    };
    if (R[47] === 1) { const r = _part47(); if (r !== undefined) return r; }
    const _part48 = (): NormalizedLog | null | undefined => {

    // AWS IAM — needs eventName matching IAM action pattern + userIdentity
    const awsIAMJ = parseAWSIAMJson(obj);
    if (awsIAMJ) return awsIAMJ;

    // Zoom webhook — needs event (meeting.*) + payload.object.id + payload.operator
    const zoomJ = ((K.has("account_id")||K.has("event_ts")||K.has("payload"))&&(K.has("event")||K.has("event_type"))) ? parseZoomJson(obj) : null; /*key*/
    if (zoomJ) return zoomJ;

    // ── Batch 60 JSON parsers — Cisco ASA, FortiGate, Azure NSG Flow, GCP VPC Flow ───────────────

    // Cisco ASA — needs message_code matching ASA-X-XXXXXX pattern
    const ciscoASAJ = ((K.has("cisco_asa_message_code")||K.has("message_code")||K.has("msg_code"))) ? parseCiscoASAJson(obj) : null; /*key*/
    if (ciscoASAJ) return ciscoASAJ;

    // FortiGate — needs logid (10-digit) + devname starts FG + srcip + action
    const fortiGateJ = ((K.has("src_ip")||K.has("srcip"))) ? parseFortiGateJson(obj) : null; /*key*/
    if (fortiGateJ) return fortiGateJ;

    // Azure NSG Flow — needs category=NetworkSecurityGroupFlowEvent or nsgName + flows
    const azureNSGJ = parseAzureNSGFlowJson(obj);
    if (azureNSGJ) return azureNSGJ;

    // GCP VPC Flow — needs resource.type=gce_subnetwork + jsonPayload.connection.src_ip
    const gcpVPCJ = parseGCPVPCFlowJson(obj);
    if (gcpVPCJ) return gcpVPCJ;
      return undefined;
    };
    if (R[48] === 1) { const r = _part48(); if (r !== undefined) return r; }
    const _part49 = (): NormalizedLog | null | undefined => {

    // ── Batch 59 JSON parsers — Venafi, Sectigo, DigiCert, AppViewX, cert-manager ────────────────

    // Venafi TLS Protect — needs CertificateDN + EventName + Result + RequestedBy
    const venafiJ = ((K.has("CertificateDN")||K.has("EventName")||K.has("EventType")||K.has("certificateDN")||K.has("certificate_dn")||K.has("event_name"))) ? parseVenafiJson(obj) : null; /*key*/
    if (venafiJ) return venafiJ;

    // Sectigo CA — needs event + cn + serialNumber + validTo + template
    const sectigoJ = ((K.has("cn")||K.has("commonName")||K.has("subjectDN")||K.has("template")||K.has("validTo"))&&(K.has("action")||K.has("cn")||K.has("commonName")||K.has("event")||K.has("eventType")||K.has("subjectDN"))) ? parseSectigoJson(obj) : null; /*key*/
    if (sectigoJ) return sectigoJ;

    // DigiCert CertCentral — needs order_id + common_name + status + product_name_id
    const digiCertJ = ((K.has("certificate")||K.has("commonName")||K.has("common_name")||K.has("orderId")||K.has("order_id"))&&(K.has("date_created")||K.has("product_name_id")||K.has("status"))) ? parseDigiCertJson(obj) : null; /*key*/
    if (digiCertJ) return digiCertJ;

    // AppViewX — needs event + certId + commonName + daysToExpiry
    const appViewXJ = ((K.has("commonName")||K.has("daysToExpiry")||K.has("workflowName"))&&(K.has("action")||K.has("certId")||K.has("cert_id")||K.has("event")||K.has("eventType")||K.has("id"))) ? parseAppViewXJson(obj) : null; /*key*/
    if (appViewXJ) return appViewXJ;

    // cert-manager k8s — needs kind=Certificate/CertificateRequest + metadata.name + spec.issuerRef
    const certMgrJ = ((K.has("metadata")||K.has("name")||K.has("namespace"))) ? parseCertManagerJson(obj) : null; /*key*/
    if (certMgrJ) return certMgrJ;

    // ── Batch 58 JSON parsers — Coralogix, Graylog Enterprise, Devo ──────────────────────────────

    // Coralogix — needs applicationName + subsystemName + severity + text
    const coralogixJ = ((K.has("app_name")||K.has("applicationName")||K.has("application_name")||K.has("subsystemName")||K.has("subsystem_name"))&&(K.has("computerName")||K.has("severity")||K.has("text"))&&(K.has("computerName")||K.has("coralogix")||K.has("subsystemName")||K.has("subsystem_name")||K.has("text")||K.has("vendor"))) ? parseCoralogixJson(obj) : null; /*key*/
    if (coralogixJ) return coralogixJ;

    // Graylog GELF — needs version + host + short_message + level
    const graylogJ = ((K.has("full_message")||K.has("short_message"))&&K.has("host")) ? parseGraylogJson(obj) : null; /*key*/
    if (graylogJ) return graylogJ;

    // Devo — needs domain + table + srcIp/eventdate + score
    const devoJB52501 = ((K.has("ingest_rate")||K.has("relay_id"))&&(K.has("devo_version")||K.has("domain")||K.has("table_name"))) && (NG.has(6579574)||NG.has(7627106)||NG.has(6582125)) ? parseDevoJson(obj) : null; /*key*/ /*lit:devo_version,table_name,domain*/
    if (devoJB52501) return devoJB52501;

    // ── Batch 57 JSON parsers — Rapid7 InsightIDR, Carbon Black App Control, Ivanti EPMM, Jamf, Absolute ──

    // Rapid7 InsightIDR — needs event_type + asset_id/source_ip + user
    const r7IDR = ((K.has("asset")||K.has("destination_ip")||K.has("source_ip")||K.has("user"))&&(K.has("assetId")||K.has("asset_id")||K.has("eventType")||K.has("event_type")||K.has("type"))) ? parseRapid7InsightIDRJson(obj) : null; /*key*/
    if (r7IDR) return r7IDR;

    // Carbon Black App Control — needs fileName + policyName + computerName + fileState
    const cbAppCtrl = ((K.has("enforcementLevel")||K.has("enforcement_level")||K.has("fileCatalogId")||K.has("fileState")||K.has("file_state")||K.has("installerFileName"))&&(K.has("eventType")||K.has("event_type")||K.has("fileName")||K.has("file_name")||K.has("path")||K.has("type"))) ? parseCarbonBlackAppControlJson(obj) : null; /*key*/
    if (cbAppCtrl) return cbAppCtrl;

    // Ivanti EPMM (MobileIron) — needs deviceId + platform + complianceState
    const ivantiEPMM = ((K.has("complianceState")||K.has("compliance_state")||K.has("policyViolation"))&&(K.has("deviceId")||K.has("device_id")||K.has("id")||K.has("operatingSystem")||K.has("os")||K.has("platform"))) ? parseIvantiEPMMJson(obj) : null; /*key*/
    if (ivantiEPMM) return ivantiEPMM;

    // Jamf Pro — needs event_type + serialNumber + computerName + policyName
    const jamfJ = ((K.has("event")||K.has("eventType")||K.has("event_type")||K.has("serialNumber")||K.has("serial_number")||K.has("udid"))) ? parseJamfJson(obj) : null; /*key*/
    if (jamfJ) return jamfJ;

    // Absolute Security — needs eventType + deviceId + freezeType/location
    const absoluteJ = ((K.has("deviceId")||K.has("device_id")||K.has("event")||K.has("eventType")||K.has("event_type"))) ? parseAbsoluteSecurityJson(obj) : null; /*key*/
    if (absoluteJ) return absoluteJ;

    // ── Batch 56 JSON parsers — Tenable.sc, Qualys VMDR, ESET Endpoint, KnowBe4 ──────────────────

    // Tenable.sc — needs scanId/scanName + severity/vulnCount + ipAddress
    const tenableSC = ((K.has("plugin_id")||K.has("repository_id")||K.has("tsc_version"))&&(K.has("scan_policy")||K.has("severity"))) && (NG.has(7631715)||NG.has(7367797)||NG.has(7497072)) ? parseTenableSCJson(obj) : null; /*key*/ /*lit:tsc_version,plugin_id,repository_id*/
    if (tenableSC) return tenableSC;

    // Qualys VMDR — needs QID + Severity + IP + CVE/Status
    const qualysVMDR = ((K.has("cloud_agent")||K.has("detection_status"))&&(K.has("qid")||K.has("qualys_version")||K.has("subscription_id"))) && (NG.has(7435617)||NG.has(7432548)||NG.has(7566690)) ? parseQualysVMDRJson(obj) : null; /*key*/ /*lit:qualys_version,qid,subscription_id*/
    if (qualysVMDR) return qualysVMDR;

    // ESET Endpoint — needs threat + computer + action
    const esetEP = ((K.has("computer")||K.has("device_uuid")||K.has("hostname"))&&(K.has("malware_name")||K.has("threat")||K.has("threat_name"))) ? parseEsetEndpointJson(obj) : null; /*key*/
    if (esetEP) return esetEP;

    // KnowBe4 — needs event_type + recipient_email + campaign_name/risk_score
    const kb4 = ((K.has("email")||K.has("event")||K.has("eventType")||K.has("event_type")||K.has("recipient_email")||K.has("user"))) ? parseKnowBe4Json(obj) : null; /*key*/
    if (kb4) return kb4;

    // ── Batch 55 JSON parsers — SailPoint IdentityNow, BeyondTrust, OneIdentity, Saviynt, Entrust ──

    // SailPoint IdentityNow — needs event + identityId + entitlementName/applicationName
    const inowB55 = ((K.has("applicationName")||K.has("entitlementName"))&&(K.has("event")||K.has("eventType")||K.has("identityId")||K.has("identityName")||K.has("requesterId")||K.has("type"))) ? parseSailPointINowJson(obj) : null; /*key*/
    if (inowB55) return inowB55;

    // BeyondTrust PAM — needs session_id + username + system_name/target + session_type
    const btB55 = ((K.has("PolicyName")||K.has("policy_name"))&&(K.has("SessionId")||K.has("Status")||K.has("session_id")||K.has("status"))) && (NG.has(7368556)) ? parseBeyondTrustJson(obj) : null; /*key*/ /*lit:policy_name,policyname*/
    if (btB55) return btB55;

    // One Identity Safeguard — needs EventType + Asset + User + Account + TicketNumber
    const oneIdB55 = ((K.has("Account")||K.has("Principal")||K.has("User"))&&(K.has("Asset")||K.has("AssetName")||K.has("EventType")||K.has("event_type"))) ? parseOneIdentityJson(obj) : null; /*key*/
    if (oneIdB55) return oneIdB55;

    // Saviynt IGA — needs requestType + requestor + entitlement + riskScore
    const saviyntB55 = ((K.has("certificationid")||K.has("task_type"))&&(K.has("endpoint")||K.has("system_name"))&&(K.has("requestedFor")||K.has("user_name")||K.has("username"))) && (NG.has(7627123)||NG.has(6514034)) ? parseSaviyntJson(obj) : null; /*key*/ /*lit:task_type,certificationid*/
    if (saviyntB55) return saviyntB55;

    // Entrust HSM / nShield — needs operation + keyId + module includes hsm/nshield
    const entrustB55 = ((K.has("Operation")||K.has("eventType")||K.has("keyId")||K.has("key_id")||K.has("objectLabel")||K.has("operation"))) ? parseEntrustHSMJson(obj) : null; /*key*/
    if (entrustB55) return entrustB55;

    // ── Batch 54 JSON parsers — Cisco Meraki, Panorama, Checkpoint, Juniper Mist, New Relic ────────

    // Cisco Meraki event — needs type + organizationName/deviceName includes meraki + srcIp
    const merakiB54 = ((K.has("occurredAt")||K.has("sentAt"))&&(K.has("network")||K.has("networkId")||K.has("networkName"))&&(K.has("alertType")||K.has("alertTypeId")||K.has("type"))) ? parseCiscoMerakiJson(obj) : null; /*key*/
    if (merakiB54) return merakiB54;

    // Palo Alto Panorama — needs type + serial + src + dst + rule + threat_id
    const panoramaB54 = ((K.has("device_serial")||K.has("serial"))&&(K.has("dst")||K.has("rule")||K.has("src")||K.has("threat_id"))&&(K.has("log_type")||K.has("type"))) ? parsePaloAltoPanoramaJson(obj) : null; /*key*/
    if (panoramaB54) return panoramaB54;
      return undefined;
    };
    if (R[49] === 1) { const r = _part49(); if (r !== undefined) return r; }
    const _part50 = (): NormalizedLog | null | undefined => {

    // Check Point Infinity — needs product=checkpoint + action + src + dst + blade
    const checkpointB54 = parseCheckPointInfinityJson(obj);
    if (checkpointB54) return checkpointB54;
      return undefined;
    };
    if (R[50] === 1) { const r = _part50(); if (r !== undefined) return r; }
    const _part51 = (): NormalizedLog | null | undefined => {

    // Juniper Mist wireless — needs type + client_mac + ssid + ap_id + site_name
    const mistB54 = (K.has("site_name")&&K.has("mac")&&(K.has("ap")||K.has("site_id")||K.has("timestamp"))) ? parseJuniperMistJson(obj) : null; /*key*/
    if (mistB54) return mistB54;

    // New Relic alert — needs condition_name + policy_name + current_state + account_id
    const newrelicB54 = ((K.has("account_id")||K.has("condition_id")||K.has("current_state"))&&(K.has("alert_name")||K.has("condition_name")||K.has("policy")||K.has("policy_name")||K.has("title"))) ? parseNewRelicSecurityJson(obj) : null; /*key*/
    if (newrelicB54) return newrelicB54;

    // Dynatrace security problem — needs displayId + title + severityLevel + impactLevel
    const dynatraceB54 = ((K.has("impactLevel")||K.has("rootCauseEntity")||K.has("severityLevel"))&&(K.has("displayId")||K.has("displayName")||K.has("problemId")||K.has("title"))) ? parseDynatraceSecurityJson(obj) : null; /*key*/
    if (dynatraceB54) return dynatraceB54;

    // ── Batch 53 JSON parsers — Falco, Trivy, OWASP ZAP, Semgrep, Datadog, Orca ──────────────────

    // Falco runtime security — needs rule + priority + output_fields.proc.name
    const falcoB53 = ((K.has("fields")||K.has("output")||K.has("output_fields"))&&K.has("priority")&&K.has("rule")) ? parseFalcoRuntimeJson(obj) : null; /*key*/
    if (falcoB53) return falcoB53;

    // Trivy container scan — needs ArtifactName + Results[].Vulnerabilities[] or VulnerabilityID
    const trivyB53 = (K.has("Results")&&(K.has("ArtifactName")||K.has("Results")||K.has("artifact_name"))) ? parseTrivyJson(obj) : null; /*key*/
    if (trivyB53) return trivyB53;

    // OWASP ZAP DAST — needs alert + riskcode + cweid + url/instances[]
    const zapB53 = ((K.has("cweid")||K.has("instances")||K.has("url"))&&(K.has("alert")||K.has("name"))) ? parseOWASPZAPJson(obj) : null; /*key*/
    if (zapB53) return zapB53;
      return undefined;
    };
    if (R[51] === 1) { const r = _part51(); if (r !== undefined) return r; }
    const _part52 = (): NormalizedLog | null | undefined => {

    // Semgrep SAST — needs check_id + path + extra.severity + extra.message
    const semgrepB53 = (NG.has(6514789)||NG.has(7501164)) ? parseSemgrepJson(obj) : null; /*lit:check_id,rule_id*/
    if (semgrepB53) return semgrepB53;
      return undefined;
    };
    if (R[52] === 1) { const r = _part52(); if (r !== undefined) return r; }
    const _part53 = (): NormalizedLog | null | undefined => {

    // Datadog Security Signal — needs type=signal + attributes.rule.name + attributes.status
    const datadogB53 = ((K.has("attributes")||K.has("severity")||K.has("signal_id"))) ? parseDatadogSecurityJson(obj) : null; /*key*/
    if (datadogB53) return datadogB53;

    // Orca Security — needs type + severity + asset_name + subject_type + rule_id
    const orcaB53 = (K.has("type_string")&&(K.has("asset_id")||K.has("cloud_provider"))&&K.has("state")) ? parseOrcaSecurityJson(obj) : null; /*key*/
    if (orcaB53) return orcaB53;

    // ── Batch 52 JSON parsers — Juniper, FortiNAC, Varonis, Proofpoint TAP, Mimecast, Exabeam ─────

    // Juniper SRX/EX/QFX — needs event-tag + source-address + destination-address + product=juniper
    const juniperB52 = ((K.has("event-tag")||K.has("eventTag"))) ? parseJuniperSRXJson(obj) : null; /*key*/
    if (juniperB52) return juniperB52;

    // Fortinet FortiNAC — needs macAddress + authResult + product=fortinac
    const fortiNacB52 = ((K.has("action")||K.has("authResult")||K.has("mac")||K.has("macAddress")||K.has("status"))) ? parseFortiNACJson(obj) : null; /*key*/
    if (fortiNacB52) return fortiNacB52;

    // Varonis DatAdvantage — needs alertName + userName + resourcePath + accessType
    const varonisB52 = ((K.has("AlertName")||K.has("RuleName")||K.has("alert_name")||K.has("rule_name"))&&(K.has("ByUser")||K.has("UserName")||K.has("actor")||K.has("by_user")||K.has("user_name"))&&(K.has("AlertId")||K.has("Severity")||K.has("alert_id")||K.has("severity"))) && (NG.has(6384741)||NG.has(7501164)) ? parseVaronisJson(obj) : null; /*key*/ /*lit:alert_name,rule_name*/
    if (varonisB52) return varonisB52;

    // Proofpoint TAP — needs type + threatsInfoMap[] + senderAddress + recipientAddress
    const ppTapB52 = ((K.has("GUID")||K.has("messagesBlocked")||K.has("messagesDelivered")||K.has("recipient")||K.has("recipients")||K.has("sender"))&&(K.has("classification")||K.has("messagesBlocked")||K.has("messagesDelivered")||K.has("threatType")||K.has("threatsInfoMap"))) && (NG.has(7628914)||NG.has(6515809)||NG.has(7169395)) ? parseProofpointTAPJson(obj) : null; /*key*/ /*lit:threattype,classification,messagesdelivered,messagesblocked*/
    if (ppTapB52) return ppTapB52;

    // Mimecast email security — needs action + senderAddress + recipientAddress + threatType
    const mimecastB52 = (K.has("recipientAddress")&&K.has("senderAddress")&&K.has("type")) ? parseMimecastJson(obj) : null; /*key*/
    if (mimecastB52) return mimecastB52;

    // Exabeam Advanced Analytics — needs riskScore + ruleId + userName + sessionId
    const exabeamB52 = ((K.has("anomaly_type")||K.has("sequence_id"))&&(K.has("exabeam_version")||K.has("risk_score")||K.has("session_id"))) && (NG.has(6649953)||NG.has(7562611)||NG.has(7498099)) ? parseExabeamJson(obj) : null; /*key*/ /*lit:exabeam_version,session_id,risk_score*/
    if (exabeamB52) return exabeamB52;

    // ── Batch 51 JSON parsers — Okta, Ping Identity, SailPoint IIQ, CyberArk PAM, Delinea ────────

    // Okta System Log — needs eventType + actor.login + outcome.result + client.ipAddress
    const oktaB51 = ((K.has("client")||K.has("outcome")||K.has("target"))&&K.has("actor")&&(K.has("eventType")||K.has("event_type"))) ? parseOktaWorkforceJson(obj) : null; /*key*/
    if (oktaB51) return oktaB51;
      return undefined;
    };
    if (R[53] === 1) { const r = _part53(); if (r !== undefined) return r; }
    const _part54 = (): NormalizedLog | null | undefined => {

    // Ping Identity / PingFederate — needs event.type + actorUserId + applicationId
    const pingB51 = parsePingIdentityJson(obj);
    if (pingB51) return pingB51;
      return undefined;
    };
    if (R[54] === 1) { const r = _part54(); if (r !== undefined) return r; }
    const _part55 = (): NormalizedLog | null | undefined => {

    // SailPoint IdentityIQ — needs taskName + targetName + completionStatus + entitlementChanges
    const sailpointB51 = ((K.has("completionStatus")||K.has("entitlementChanges")||K.has("policyViolations"))&&(K.has("nativeIdentity")||K.has("ownerName")||K.has("targetName")||K.has("task")||K.has("taskName")||K.has("type"))) ? parseSailPointIIQJson(obj) : null; /*key*/
    if (sailpointB51) return sailpointB51;

    // CyberArk PAM — needs Vault + Safe + Activity + AccountName + User
    const cyberarkB51 = ((K.has("User")||K.has("Username"))&&(K.has("PAMActionID")||K.has("Type"))) && (NG.has(6519138)||NG.has(7364973)) ? parseCyberArkJson(obj) : null; /*key*/ /*lit:cyberark,pamactionid*/
    if (cyberarkB51) return cyberarkB51;

    // Delinea Secret Server — needs EventType + SecretId + SecretName + UserDisplayName
    const delineaB51 = ((K.has("FolderPath")||K.has("SecretName")||K.has("UserDisplayName"))&&(K.has("Action")||K.has("EventType")||K.has("SecretId")||K.has("event_type")||K.has("secret_id"))) ? parseDelineaJson(obj) : null; /*key*/
    if (delineaB51) return delineaB51;

    // ── Batch 50 JSON parsers — HashiCorp Vault, Prisma Cloud, F5 BIG-IP, Cisco Duo, Lacework ────

    // HashiCorp Vault audit — needs type=request|response + request.path + auth.display_name
    const vaultB50 = ((K.has("auth")||K.has("request"))) ? parseHashiCorpVaultJson(obj) : null; /*key*/
    if (vaultB50) return vaultB50;

    // Prisma Cloud alert — needs policy.name + resource.rrn + severity + status
    const prismaB50 = ((K.has("accountId")||K.has("cloudType")||K.has("resource")||K.has("resource_id")||K.has("rrn"))&&(K.has("policy")||K.has("policyName")||K.has("policy_name")||K.has("resource")||K.has("resource_id"))&&(K.has("reason")||K.has("severity")||K.has("status"))) ? parsePrismaCloudJson(obj) : null; /*key*/
    if (prismaB50) return prismaB50;

    // F5 BIG-IP ASM — needs unit_hostname + attack_type + ip_client
    const f5B50 = ((K.has("attack_type")||K.has("hostname")||K.has("sig_name")||K.has("unit_hostname"))) ? parseF5BIGIPJson(obj) : null; /*key*/
    if (f5B50) return f5B50;

    // Cisco Duo auth log — needs result + factor + user.name + access_device.ip
    const duoB50 = ((K.has("application")||K.has("factor")||K.has("integration"))&&(K.has("auth_result")||K.has("result"))&&(K.has("user")||K.has("username"))) ? parseCiscoDuoJson(obj) : null; /*key*/
    if (duoB50) return duoB50;

    // Lacework alert — needs alertId/policyId + severity + alertType
    const laceworkB50 = ((K.has("ALERT_ID")||K.has("POLICY_ID")||K.has("alertId")||K.has("policyId"))&&(K.has("SEVERITY")||K.has("alertType")||K.has("severity"))) ? parseLaceworkJson(obj) : null; /*key*/
    if (laceworkB50) return laceworkB50;

    // Wiz cloud security issue — needs id + severity + resource.type + status
    const wizB50 = (K.has("id")&&K.has("severity")) ? parseWizJson(obj) : null; /*key*/
    if (wizB50) return wizB50;

    // ── Batch 49 JSON parsers — Elastic Security, Splunk, QRadar, Imperva, Aruba, LogRhythm ─────

    // Elastic Security detection alert — needs kibana.alert.rule.name + kibana.alert.severity
    const elasticSecB49 = ((K.has("kibana.alert.rule.name")||K.has("kibana.alert.severity")||K.has("rule")||K.has("severity")||K.has("signal"))) ? parseElasticSecurityJson(obj) : null; /*key*/
    if (elasticSecB49) return elasticSecB49;

    // Splunk ES Notable Event — needs search_name + severity + rule_id/risk_score
    const splunkB49 = ((K.has("notable")||K.has("rule_id")||K.has("search_name"))&&(K.has("notable")||K.has("risk_score")||K.has("severity"))) ? parseSplunkNotableJson(obj) : null; /*key*/
    if (splunkB49) return splunkB49;

    // IBM QRadar offense — needs offense_id + magnitude + description + event_count
    const qradarB49 = (K.has("offense_type")&&K.has("description")&&K.has("severity")) ? parseQRadarJson(obj) : null; /*key*/
    if (qradarB49) return qradarB49;

    // Imperva WAF — needs attack_type + client_ip + product=imperva
    const impervaB49 = ((K.has("attackType")||K.has("attack_type")||K.has("violation_reason"))&&(K.has("clientIp")||K.has("client_ip")||K.has("src_ip"))) ? parseImpervaJson(obj) : null; /*key*/
    if (impervaB49) return impervaB49;

    // Aruba ClearPass — needs mac_address + auth_status + role_name/enforcement_profile
    const clearpassB49 = ((K.has("enforcement_profile")||K.has("role_name")||K.has("service_name"))&&(K.has("auth_status")||K.has("authentication_status")||K.has("mac")||K.has("macAddress")||K.has("mac_address")||K.has("result"))) ? parseArubaClearPassJson(obj) : null; /*key*/
    if (clearpassB49) return clearpassB49;

    // LogRhythm SIEM alarm — needs alarmId + riskBasedPriorityMax + alarmRuleName
    const logrhythmB49 = ((K.has("AlarmRuleName")||K.has("alarmRuleName")||K.has("riskBasedPriorityMax"))&&(K.has("AlarmID")||K.has("AlarmRuleID")||K.has("alarmId")||K.has("alarmRuleId"))) ? parseLogRhythmJson(obj) : null; /*key*/
    if (logrhythmB49) return logrhythmB49;

    // ── Batch 48 JSON parsers — Sentinel, Azure Firewall, MDI, Entra ID, Netskope ────────────────

    // Microsoft Sentinel SecurityAlert/Incident — needs AlertName + WorkspaceResourceId + AlertSeverity
    const sentinelB48 = ((K.has("AlertSeverity")||K.has("Tactics")||K.has("WorkspaceResourceId")||K.has("workspaceResourceId"))&&(K.has("AlertName")||K.has("alertName")||K.has("properties"))) ? parseMSSentinelJson(obj) : null; /*key*/
    if (sentinelB48) return sentinelB48;
      return undefined;
    };
    if (R[55] === 1) { const r = _part55(); if (r !== undefined) return r; }
    const _part56 = (): NormalizedLog | null | undefined => {

    // Azure Firewall Diagnostic Log — needs category=AzureFirewallNetworkRule + properties.msg
    const azfwB48 = parseAzureFirewallJson(obj);
    if (azfwB48) return azfwB48;

    // Microsoft Defender for Identity — needs alertType + product=Defender Identity + targetUser
    const mdiB48 = ((K.has("alertType")||K.has("properties")||K.has("title"))) ? parseMDIJson(obj) : null; /*key*/
    if (mdiB48) return mdiB48;

    // Microsoft Entra ID sign-in log — needs userPrincipalName + ipAddress + conditionalAccessStatus
    const entraB48 = ((K.has("appDisplayName")||K.has("conditionalAccessPolicies")||K.has("resourceDisplayName"))&&(K.has("conditionalAccessStatus")||K.has("ipAddress")||K.has("location"))&&(K.has("userId")||K.has("userPrincipalName"))) ? parseMSEntraIDJson(obj) : null; /*key*/
    if (entraB48) return entraB48;

    // Netskope CASB / SSE event — needs app + user + appcategory/dlp_profile
    const netskopeB48 = ((K.has("dlp_profile")||K.has("traffic_type"))&&(K.has("app_session_id")||K.has("cloud_app")||K.has("netskope_version"))) && (NG.has(7234932)||NG.has(6385776)||NG.has(6515823)) ? parseNetskopeSSEJson(obj) : null; /*key*/ /*lit:netskope_version,app_session_id,cloud_app*/
    if (netskopeB48) return netskopeB48;

    // Microsoft Graph Security API alert — needs @odata.type includes microsoft.graph + vendorInformation
    const graphSecB48 = ((K.has("category")||K.has("displayName")||K.has("title"))) ? parseMicrosoftGraphSecurityJson(obj) : null; /*key*/
    if (graphSecB48) return graphSecB48;

    // Zscaler Internet Access (ZIA) JSON — needs sourcetype includes zscaler + url + login
    const ziaB48 = parseZscalerInternetAccessJson(obj);
    if (ziaB48) return ziaB48;
      return undefined;
    };
    if (R[56] === 1) { const r = _part56(); if (r !== undefined) return r; }
    const _part57 = (): NormalizedLog | null | undefined => {

    // ── Batch 47 JSON parsers — Intune, Defender for Cloud, SentinelOne Ranger, Tanium, Sophos ──

    // Microsoft Intune device compliance — needs operationType + targetResources + actor.userPrincipalName
    const intuneB47 = ((K.has("complianceState")||K.has("deviceId")||K.has("deviceName")||K.has("managedDeviceComplianceState")||K.has("resources")||K.has("targetResources"))) ? parseMSIntuneJson(obj) : null; /*key*/
    if (intuneB47) return intuneB47;

    // Microsoft Defender for Cloud alert — needs alertType + productName includes Defender/ASC
    const mdfcB47 = ((K.has("AlertType")||K.has("alertType")||K.has("name")||K.has("properties"))) ? parseMSDefenderForCloudJson(obj) : null; /*key*/
    if (mdfcB47) return mdfcB47;

    // SentinelOne Ranger IoT — needs deviceType + riskLevel + macAddress
    const rangerB47 = ((K.has("device")||K.has("deviceType")||K.has("riskLevel"))) ? parseSentinelOneRangerJson(obj) : null; /*key*/
    if (rangerB47) return rangerB47;

    // Tanium Threat Response — needs intelId/threatName + computerName + severity
    const taniumB47 = ((K.has("intel")||K.has("intelDocName")||K.has("intelId")||K.has("intelName")||K.has("intel_id")||K.has("threat"))&&(K.has("computerName")||K.has("hostname")||K.has("intel")||K.has("intelId")||K.has("intel_id"))) ? parseTaniumThreatJson(obj) : null; /*key*/
    if (taniumB47) return taniumB47;

    // Sophos Intercept X — needs name/type includes ransomware|malware + location
    const sophosB47 = ((K.has("alert")||K.has("name")||K.has("threat")||K.has("type"))) ? parseSophosInterceptXJson(obj) : null; /*key*/
    if (sophosB47) return sophosB47;

    // Qualys CSAM / Cloud Agent — needs QID + HostName + Severity
    const qualysB47 = ((K.has("QID")||K.has("qid"))&&(K.has("HostName")||K.has("dnsName")||K.has("hostName"))) ? parseQualysCSAMJson(obj) : null; /*key*/
    if (qualysB47) return qualysB47;

    // Tenable.io vulnerability finding — needs plugin_id + asset.hostname + severity.name
    const tenableB47 = ((K.has("plugin")||K.has("plugin_id"))&&K.has("asset")) ? parseTenableIOJson(obj) : null; /*key*/
    if (tenableB47) return tenableB47;

    // Rapid7 InsightVM vulnerability — needs vulnerability_id + asset.host_name + severity
    const rapid7B47 = ((K.has("insightvm_version")||K.has("scan_id")||K.has("vuln_id"))&&(K.has("asset_id")||K.has("insightvm_version"))) && (NG.has(6909555)||NG.has(7562081)||NG.has(7763308)) ? parseRapid7InsightVMJson(obj) : null; /*key*/ /*lit:insightvm_version,scan_id,vuln_id*/
    if (rapid7B47) return rapid7B47;

    // ── Batch 46 JSON parsers — Google Workspace Audit, GCP Services ────────────────────────────

    // Google Workspace Admin Audit — needs kind includes "admin#reports" + events[].type
    const gwAdminB46 = (K.has("events")&&K.has("kind")) && (NG.has(6382701)) ? parseGoogleWorkspaceAdminJson(obj) : null; /*key*/ /*lit:admin#reports,admin#audit*/
    if (gwAdminB46) return gwAdminB46;

    // Google Workspace Login Audit — needs kind + events[0].type === "login"
    const gwLoginB46 = (K.has("events")&&(K.has("events")||K.has("kind"))&&K.has("actor")) ? parseGoogleWorkspaceLoginJson(obj) : null; /*key*/
    if (gwLoginB46) return gwLoginB46;

    // Google Workspace Token/OAuth Audit — needs events[0].type === "token"
    const gwTokenB46 = (K.has("events")&&K.has("actor")) ? parseGoogleWorkspaceTokenJson(obj) : null; /*key*/
    if (gwTokenB46) return gwTokenB46;

    // GCP Cloud Run — needs protoPayload.methodName includes "cloud.run" + principalEmail
    const gcpRunB46 = (K.has("protoPayload")) ? parseGCPCloudRunJson(obj) : null; /*key*/
    if (gcpRunB46) return gcpRunB46;

    // GCP BigQuery — needs protoPayload.methodName includes "bigquery" + principalEmail
    const gcpBqB46 = (K.has("protoPayload")) ? parseGCPBigQueryJson(obj) : null; /*key*/
    if (gcpBqB46) return gcpBqB46;

    // GCP Cloud Build — needs protoPayload.methodName includes "cloudbuild" + buildId
    const gcpBuildB46 = (K.has("protoPayload")) ? parseGCPCloudBuildJson(obj) : null; /*key*/
    if (gcpBuildB46) return gcpBuildB46;

    // GCP Artifact Registry — needs protoPayload.methodName includes "artifactregistry"
    const gcpArB46 = (K.has("protoPayload")) ? parseGCPArtifactRegistryJson(obj) : null; /*key*/
    if (gcpArB46) return gcpArB46;

    // GCP BeyondCorp Enterprise — needs protoPayload.methodName includes "beyondcorp"
    const gcpBcB46 = (K.has("protoPayload")) ? parseGCPBeyondCorpJson(obj) : null; /*key*/
    if (gcpBcB46) return gcpBcB46;

    // ── Batch 45 JSON parsers — AWS Detective, Shield, SSM, Route53, Organizations ────────────────

    // AWS Detective JSON — needs findingType + entityArn + accountId + service/severity
    const detectiveB45 = ((K.has("entityArn")||K.has("entity_arn")||K.has("findingType")||K.has("finding_type")||K.has("graphArn")||K.has("graph_arn"))&&(K.has("accountId")||K.has("account_id")||K.has("description")||K.has("summary")||K.has("title"))&&(K.has("service")||K.has("severity"))) ? parseAWSDetectiveJson(obj) : null; /*key*/
    if (detectiveB45) return detectiveB45;

    // AWS Shield Advanced JSON — needs AttackId + AttackVectors/AttackType + ResourceArn
    const shieldB45 = ((K.has("AttackVectors")||K.has("ResourceArn")||K.has("attack_vectors")||K.has("resource_arn"))&&(K.has("AttackId")||K.has("AttackType")||K.has("AttackVectors")||K.has("alert_type")||K.has("attack_id")||K.has("attack_vectors"))) ? parseAWSShieldJson(obj) : null; /*key*/
    if (shieldB45) return shieldB45;
      return undefined;
    };
    if (R[57] === 1) { const r = _part57(); if (r !== undefined) return r; }
    const _part58 = (): NormalizedLog | null | undefined => {

    // AWS SSM Session Manager JSON — needs sessionId/target + eventType/initiatorId
    const ssmB45 = parseAWSSSMJson(obj);
    if (ssmB45) return ssmB45;
      return undefined;
    };
    if (R[58] === 1) { const r = _part58(); if (r !== undefined) return r; }
    const _part59 = (): NormalizedLog | null | undefined => {

    // AWS Route53 Resolver DNS query JSON — needs query_name + src_addr + version/vpc_id
    const route53B45 = ((K.has("queryName")||K.has("query_name"))&&(K.has("clientIp")||K.has("srcAddress")||K.has("src_addr")||K.has("srcaddr"))&&(K.has("answers")||K.has("queryAnswer")||K.has("version")||K.has("vpcId")||K.has("vpc_id"))) ? parseAWSRoute53ResolverJson(obj) : null; /*key*/
    if (route53B45) return route53B45;

    // AWS Organizations CloudTrail JSON — needs eventSource=organizations.amazonaws.com
    const orgB45 = ((K.has("eventSource")||K.has("event_source"))&&(K.has("eventName")||K.has("event_name"))) ? parseAWSOrganizationsJson(obj) : null; /*key*/
    if (orgB45) return orgB45;

    // AWS Secrets Manager CloudTrail JSON — needs eventSource=secretsmanager.amazonaws.com + secretId
    const smB45 = (K.has("requestParameters")&&(K.has("eventSource")||K.has("event_source"))&&(K.has("eventName")||K.has("event_name"))) ? parseAWSSecretsManagerJson(obj) : null; /*key*/
    if (smB45) return smB45;

    // AWS CloudWatch Alarm JSON — needs AlarmName + NewStateValue + NewStateReason
    const cwAlarmB45 = ((K.has("AlarmName")||K.has("alarm_name"))&&(K.has("NewStateValue")||K.has("new_state"))) ? parseAWSCloudWatchAlarmJson(obj) : null; /*key*/
    if (cwAlarmB45) return cwAlarmB45;

    // AWS IAM Identity Center (SSO) CloudTrail JSON — needs eventSource=sso.amazonaws.com + eventName
    const ssoB45 = ((K.has("requestParameters")||K.has("userIdentity"))&&(K.has("eventName")||K.has("event_name"))) ? parseAWSIdentityCenterJson(obj) : null; /*key*/
    if (ssoB45) return ssoB45;

    // ── Batch 44 JSON parsers — M365, Azure AD PIM, Azure Services, Exchange Online ─────────────

    // Exchange Online Unified Audit JSON — needs Operation + UserId/MailboxOwnerUPN + Exchange workload
    const exchangeB44 = ((K.has("InternetMessageId")||K.has("MailboxGuid")||K.has("MailboxItemProperties")||K.has("Subject")||K.has("Workload")||K.has("workload"))&&(K.has("Operation")||K.has("operation"))&&(K.has("MailboxOwnerUPN")||K.has("TargetMailboxOwnerUPN")||K.has("UserId")||K.has("user")||K.has("userId"))) ? parseExchangeOnlineJson(obj) : null; /*key*/
    if (exchangeB44) return exchangeB44;

    // Microsoft Teams audit JSON — needs Operation + Workload=MicrosoftTeams + UserId
    const teamsB44 = ((K.has("UserId")||K.has("userId"))&&(K.has("Operation")||K.has("operation"))) ? parseMSTeamsJson(obj) : null; /*key*/
    if (teamsB44) return teamsB44;

    // Azure AD PIM JSON — needs category=RoleManagement + role + initiatedBy.user
    const pimB44 = ((K.has("OperationName")||K.has("Properties")||K.has("operationName")||K.has("properties")||K.has("targetResources"))) ? parseAzureADPIMJson(obj) : null; /*key*/
    if (pimB44) return pimB44;

    // Azure AD Identity Protection risk event JSON — needs riskEventType + userPrincipalName
    const riskB44 = ((K.has("servicePrincipalDisplayName")||K.has("servicePrincipalId")||K.has("userDisplayName")||K.has("userId")||K.has("userPrincipalName"))) ? parseAzureADRiskEventJson(obj) : null; /*key*/
    if (riskB44) return riskB44;

    // Azure SQL audit JSON — needs category=SQLSecurityAuditEvents + action_name + database_name
    const azSqlB44 = ((K.has("ActionName")||K.has("action_name")||K.has("event_type")||K.has("sql_text")||K.has("statement"))) ? parseAzureSQLAuditJson(obj) : null; /*key*/
    if (azSqlB44) return azSqlB44;
      return undefined;
    };
    if (R[59] === 1) { const r = _part59(); if (r !== undefined) return r; }
    const _part60 = (): NormalizedLog | null | undefined => {

    // Azure AKS audit JSON — needs category=kube-audit + properties.log.verb + objectRef.resource
    const aksB44 = parseAzureAKSAuditJson(obj);
    if (aksB44) return aksB44;

    // Azure Conditional Access JSON — needs conditionalAccessPolicies[] + userPrincipalName
    const caB44 = parseAzureConditionalAccessJson(obj);
    if (caB44) return caB44;

    // Azure App Service diagnostic JSON — needs category=AppService* + properties.CsMethod/CIp
    const appSvcB44 = parseAzureAppServiceJson(obj);
    if (appSvcB44) return appSvcB44;

    // ── Batch 43 JSON parsers — Windows Telemetry, Sysmon, PowerShell, Lateral Movement ──────────

    // Sysmon JSON — needs EventID in [1-26] + Sysmon channel + Image/TargetImage
    const sysmonB43 = ((K.has("EventID")||K.has("event"))) ? parseSysmonJson(obj) : null; /*key*/
    if (sysmonB43) return sysmonB43;

    // PowerShell Script Block JSON — needs EventID 4103/4104 + ScriptBlockText/Path
    const psB43 = parseWindowsPowerShellJson(obj);
    if (psB43) return psB43;

    // Windows Logon enriched JSON — needs EventID 4624/4625 + TargetUserName + LogonType
    const winLogonB43 = parseWindowsLogonJson(obj);
    if (winLogonB43) return winLogonB43;

    // Windows Process Create JSON (EID 4688) — needs NewProcessName + SubjectUserName
    const winProcB43 = parseWindowsProcessCreateJson(obj);
    if (winProcB43) return winProcB43;

    // Windows Kerberos enriched JSON — needs EventID 4768/4769/4771 + TargetUserName/ServiceName
    const winKerbB43 = parseWindowsKerberosJson(obj);
    if (winKerbB43) return winKerbB43;

    // Windows WMI Persistence JSON — needs EventID 19/20/21 + EventNamespace/Name
    const winWMIB43 = parseWindowsWMIPersistenceJson(obj);
    if (winWMIB43) return winWMIB43;
      return undefined;
    };
    if (R[60] === 1) { const r = _part60(); if (r !== undefined) return r; }
    const _part61 = (): NormalizedLog | null | undefined => {

    // Windows security-audit JSON — the event IDs that had no JSON path at
    // all: AMSI/Defender detection, AppLocker, NTLM validation, special
    // privileges, object access, audit-policy change, group membership, WFP
    // blocks. Deliberately AFTER the parsers above, which own 4624/4625/4688/
    // 4768/4769/4103/4104, and its id set excludes theirs.
    const winAuditJson = ((K.has("EventID")||K.has("event")||K.has("winlog"))) ? parseWindowsSecurityAuditJson(obj) : null; /*key*/
    if (winAuditJson) return winAuditJson;

    // Palo Alto WildFire verdict — needs a WildFire shape AND a full SHA-256
    const wildfire = ((K.has("filedigest")||K.has("sha256"))&&(K.has("verdict")||K.has("wildfire_verdict"))) ? parseWildFireJson(obj) : null; /*key*/
    if (wildfire) return wildfire;

    // Velociraptor flow result — needs a C.<hex> ClientId AND an artifact name
    const velo = ((K.has("Artifact")||K.has("Flow")||K.has("artifact"))&&(K.has("ClientId")||K.has("client_id"))) ? parseVelociraptorFlowJson(obj) : null; /*key*/
    if (velo) return velo;

    // ── Batch 42 JSON parsers — Deep Endpoint: CrowdStrike, Palo XDR, Trellix, Defender ──────

    // CrowdStrike Falcon Device Control JSON — needs DeviceId/USBVendorId + Policy/EventType
    const csDevCtrlB42 = ((K.has("DeviceId")||K.has("USBVendorId")||K.has("device_id")||K.has("usb_vendor_id"))&&(K.has("EventType")||K.has("Policy")||K.has("event_type")||K.has("policy_name"))) ? parseCrowdStrikeDeviceControlJson(obj) : null; /*key*/
    if (csDevCtrlB42) return csDevCtrlB42;

    // CrowdStrike RTR JSON — needs SessionId/CommandName + OperatorName/EventType
    const csRTRB42 = ((K.has("CommandName")||K.has("OperatorName")||K.has("command_name")||K.has("operator")||K.has("operator_name"))&&(K.has("EventType")||K.has("SessionId")||K.has("event_type")||K.has("session_id"))) ? parseCrowdStrikeRTRJson(obj) : null; /*key*/
    if (csRTRB42) return csRTRB42;

    // CrowdStrike OverWatch JSON — needs ActivityType/ThreatName + Hostname/TacticName
    const csOWB42 = ((K.has("ComputerName")||K.has("Hostname")||K.has("TacticName")||K.has("host_name")||K.has("tactic"))&&(K.has("ActivityType")||K.has("AdversaryName")||K.has("ThreatName")||K.has("activity_type")||K.has("threat_name"))) ? parseCrowdStrikeOverWatchJson(obj) : null; /*key*/
    if (csOWB42) return csOWB42;

    // CrowdStrike LogScale (Next-Gen SIEM) JSON — needs #event_simpleName + ComputerName
    const csLogscaleB42 = ((K.has("#event_simpleName")||K.has("event_simpleName"))&&(K.has("ComputerName")||K.has("Hostname")||K.has("computer_name")||K.has("hostname"))) ? parseCrowdStrikeLogscaleJson(obj) : null; /*key*/
    if (csLogscaleB42) return csLogscaleB42;

    // Trellix DLP JSON — needs policy_name/rule_name + event_type/severity
    const trellixDLPB42 = ((K.has("PolicyName")||K.has("RuleName")||K.has("policy_name")||K.has("rule_name"))&&(K.has("EventType")||K.has("Severity")||K.has("event_type")||K.has("severity"))) ? parseTrellixDLPJson(obj) : null; /*key*/
    if (trellixDLPB42) return trellixDLPB42;
      return undefined;
    };
    if (R[61] === 1) { const r = _part61(); if (r !== undefined) return r; }
    const _part62 = (): NormalizedLog | null | undefined => {

    // Trellix ATD sandbox JSON — needs Summary.Subject.sha256 + Summary.Verdict.Severity
    const trellixATDB42 = parseTrellixATDJson(obj);
    if (trellixATDB42) return trellixATDB42;

    // Microsoft Defender MDE rich JSON — needs AlertId + Title + ComputerName/Category
    const mdeRichB42 = parseMSDefenderEndpointRich(obj);
    if (mdeRichB42) return mdeRichB42;
      return undefined;
    };
    if (R[62] === 1) { const r = _part62(); if (r !== undefined) return r; }
    const _part63 = (): NormalizedLog | null | undefined => {

    // SentinelOne Deep Visibility JSON — needs event_type + process_name + agent_id/src_ip/file_path
    const s1DeepVizB42 = ((K.has("process")||K.has("processName")||K.has("process_name"))&&(K.has("eventType")||K.has("event_type")||K.has("type"))) ? parseSentinelOneDeepVizJson(obj) : null; /*key*/
    if (s1DeepVizB42) return s1DeepVizB42;

    // Cortex XDR enriched alert JSON — needs alert_id + name + severity/category
    const cortexEnrichedB42 = ((K.has("alertId")||K.has("alert_id"))&&(K.has("alert_name")||K.has("name"))&&(K.has("category")||K.has("severity"))) ? parseCortexXDREnrichedJson(obj) : null; /*key*/
    if (cortexEnrichedB42) return cortexEnrichedB42;

    // Carbon Black Enterprise EDR JSON — needs type + process_name + device_name/username
    const cbEDRB42 = ((K.has("process")||K.has("process_name"))&&(K.has("deviceName")||K.has("device_name")||K.has("process")||K.has("username"))&&(K.has("event_type")||K.has("type"))) ? parseCarbonBlackEDRJson(obj) : null; /*key*/
    if (cbEDRB42) return cbEDRB42;

    // ── Batch 41 JSON parsers — ZTNA, IaC Security, Container Supply Chain, K8s Policy ─────

    // Twingate ZTNA JSON — needs event_type + resource + user/connector_id
    const twingateB41 = ((K.has("connectorId")||K.has("connector_id")||K.has("user")||K.has("user_email"))&&(K.has("eventType")||K.has("event_type")||K.has("resource")||K.has("resource_id")||K.has("resource_name"))&&(K.has("connectorId")||K.has("connector_id")||K.has("network_name")||K.has("source")||K.has("twingate"))) ? parseTwingateJson(obj) : null; /*key*/
    if (twingateB41) return twingateB41;

    // Tailscale JSON audit log — needs type + user/node + tailnet
    const tailscaleB41 = ((K.has("actor")||K.has("node")||K.has("node_name")||K.has("user"))&&(K.has("event")||K.has("type"))) ? parseTailscaleJson(obj) : null; /*key*/
    if (tailscaleB41) return tailscaleB41;

    // tfsec / Trivy config JSON — needs results[].rule_id + severity + location
    const tfsecB41 = (K.has("results")) ? parseTfsecJson(obj) : null; /*key*/
    if (tfsecB41) return tfsecB41;

    // KICS IaC scanner JSON — needs queries[].query_name or severity_counters
    const kicsB41 = ((K.has("queries")||K.has("severityCounters")||K.has("severity_counters"))) ? parseKICSJson(obj) : null; /*key*/
    if (kicsB41) return kicsB41;

    // Anchore Enterprise JSON — needs vulnerabilities[] + imageDigest
    const anchoreB41 = (K.has("vulnerabilities")&&(K.has("image")||K.has("imageDigest")||K.has("image_digest"))) ? parseAnchoreJson(obj) : null; /*key*/
    if (anchoreB41) return anchoreB41;

    // JFrog Artifactory audit JSON — needs subject + action + user/repo
    const artifactoryB41 = ((K.has("repoPath")||K.has("repo_path")||K.has("subject"))&&(K.has("action")||K.has("event_name")||K.has("event_type"))) ? parseJFrogArtifactoryJson(obj) : null; /*key*/
    if (artifactoryB41) return artifactoryB41;

    // Sonatype Nexus Lifecycle JSON — needs applicationId + policyName
    const sonatypeB41 = ((K.has("applicationId")||K.has("application_id"))&&(K.has("policyName")||K.has("policy_name"))) ? parseSonatypeLifecycleJson(obj) : null; /*key*/
    if (sonatypeB41) return sonatypeB41;

    // Skyhigh Security (MVISION Cloud) CASB JSON — needs type + service + user/policyName
    const skyhighB41 = ((K.has("cloud_service")||K.has("service"))&&(K.has("policyName")||K.has("policy_name"))&&(K.has("event_type")||K.has("type"))) ? parseSkyhighSecurityJson(obj) : null; /*key*/
    if (skyhighB41) return skyhighB41;

    // Kubeaudit K8s security JSON — needs AuditResultName + ResourceKind + ResourceName/Namespace
    const kubeauditB41 = ((K.has("AuditResultName")||K.has("ResourceKind")||K.has("audit_result")||K.has("resource_kind"))&&(K.has("Namespace")||K.has("ResourceName")||K.has("namespace")||K.has("resource_name"))) ? parseKubeauditJson(obj) : null; /*key*/
    if (kubeauditB41) return kubeauditB41;

    // ── Batch 40 JSON parsers — HIDS, Runtime Security, Cloud WAF, Compliance ─────────

    // Tracee eBPF runtime security JSON — needs eventName + processName + containerId/argsNum
    const traceeB40 = ((K.has("processName")||K.has("process_name"))&&(K.has("argsNum")||K.has("containerId")||K.has("container_id"))&&(K.has("eventName")||K.has("event_name"))) && (NG.has(6516590)||NG.has(6386279)) ? parseTraceeJson(obj) : null; /*key*/ /*lit:containerid,container_id,argsnum*/
    if (traceeB40) return traceeB40;

    // Tetragon (Cilium) eBPF runtime security JSON — needs process_exec/kprobe + node_name
    const tetragonB40 = ((K.has("nodeName")||K.has("node_name"))&&(K.has("process_exec")||K.has("process_exit")||K.has("process_kprobe")||K.has("process_loader"))) ? parseTetragonJson(obj) : null; /*key*/
    if (tetragonB40) return tetragonB40;

    // Elastic Auditbeat JSON — needs event.module=auditd|file_integrity|system
    const auditbeatB40 = (K.has("event")) ? parseAuditbeatJson(obj) : null; /*key*/
    if (auditbeatB40) return auditbeatB40;

    // OpenSCAP JSON — needs scan-result.profile + score + hostname
    const openscapB40 = ((K.has("report")||K.has("scan-result")||K.has("scanResult"))) ? parseOpenSCAPJson(obj) : null; /*key*/
    if (openscapB40) return openscapB40;

    // Wallarm WAF JSON — needs type + clientip/ip + target/uri
    const wallarmB40 = ((K.has("attack_type")||K.has("block_flag"))&&(K.has("response_code")||K.has("time")||K.has("timestamp"))&&(K.has("client_ip")||K.has("clientip")||K.has("ip")||K.has("target")||K.has("uri")||K.has("url"))) ? parseWallarmJson(obj) : null; /*key*/
    if (wallarmB40) return wallarmB40;

    // Signal Sciences / Fastly NGWAF JSON — needs Type + RemoteAddr + ServerHostname
    const sigSciB40 = ((K.has("RemoteAddr")||K.has("RemoteIP")||K.has("remote_addr"))&&(K.has("Hostname")||K.has("ServerHostname")||K.has("server_hostname"))&&(K.has("Type")||K.has("type"))) ? parseSignalSciencesJson(obj) : null; /*key*/
    if (sigSciB40) return sigSciB40;

    // Grafana OnCall JSON webhook — needs alert_uid/title + state
    const grafanaOncallB40 = ((K.has("alertUid")||K.has("alert_uid")||K.has("name")||K.has("title"))&&(K.has("link_to_upstream_details")||K.has("state")||K.has("status"))&&(K.has("alertUid")||K.has("alert_uid")||K.has("grafana")||K.has("link_to_upstream_details")||K.has("oncall_webhook")||K.has("source"))) ? parseGrafanaOnCallJson(obj) : null; /*key*/
    if (grafanaOncallB40) return grafanaOncallB40;

    // OpenSearch Security audit JSON — needs audit_category + audit_cluster_name
    const opensearchSecB40 = ((K.has("audit_cluster_name")||K.has("audit_node_name"))&&(K.has("auditCategory")||K.has("audit_category"))) ? parseOpenSearchSecurityJson(obj) : null; /*key*/
    if (opensearchSecB40) return opensearchSecB40;

    // Thales CipherTrust Manager JSON — needs type/operation + key_id/affected_key
    const ciphertrustB40 = ((K.has("affected_key")||K.has("client_info")||K.has("key_id")||K.has("resource_id"))&&(K.has("id")||K.has("time")||K.has("timestamp"))&&(K.has("event_type")||K.has("operation")||K.has("type"))) ? parseThalesCipherTrustJson(obj) : null; /*key*/
    if (ciphertrustB40) return ciphertrustB40;

    // ── Batch 39 JSON parsers — DAST/Secrets Scanners, Backup Platforms, DDoS ────────

    // Invicti (Netsparker) JSON — needs Vulnerabilities[] + Target/ScanProfile
    const invictiB39 = ((K.has("Netsparker")||K.has("ScanProfile")||K.has("ScanType")||K.has("netsparker")||K.has("scanProfile")||K.has("scan_type"))&&(K.has("Vulnerabilities")||K.has("vulnerabilities"))) ? parseInvictiJson(obj) : null; /*key*/
    if (invictiB39) return invictiB39;

    // Nuclei JSON — needs template-id + info.severity
    const nucleiB39 = ((K.has("template-id")||K.has("templateId"))) ? parseNucleiJson(obj) : null; /*key*/
    if (nucleiB39) return nucleiB39;

    // Bandit Python SAST JSON — needs results[] + metrics
    const banditB39 = (K.has("metrics")&&K.has("results")) ? parseBanditJson(obj) : null; /*key*/
    if (banditB39) return banditB39;

    // Brakeman Ruby SAST JSON — needs warnings[] + scan_info
    const brakemanB39 = (K.has("scan_info")&&K.has("warnings")) ? parseBrakemanJson(obj) : null; /*key*/
    if (brakemanB39) return brakemanB39;

    // TruffleHog secrets scanner JSON — needs DetectorName
    const trufflehogB39 = ((K.has("DetectorName")||K.has("detectorName")||K.has("detector_name"))) ? parseTruffleHogJson(obj) : null; /*key*/
    if (trufflehogB39) return trufflehogB39;
      return undefined;
    };
    if (R[63] === 1) { const r = _part63(); if (r !== undefined) return r; }
    const _part64 = (): NormalizedLog | null | undefined => {

    // NetScout / Arbor DDoS JSON — needs alert.id + alert.type + alert.importance/severity
    const netscoutB39 = parseNetScoutArborJson(obj);
    if (netscoutB39) return netscoutB39;
      return undefined;
    };
    if (R[64] === 1) { const r = _part64(); if (r !== undefined) return r; }
    const _part65 = (): NormalizedLog | null | undefined => {

    // Acronis Cyber Protect JSON — needs event_type + status + machine_name/plan_name
    const acronisB39 = ((K.has("backup_size")||K.has("planName")||K.has("plan_name")||K.has("task_id"))&&(K.has("host")||K.has("machineName")||K.has("machine_name")||K.has("result")||K.has("status"))&&(K.has("eventType")||K.has("event_type")||K.has("type"))) && (NG.has(7367777)||NG.has(6447459)||NG.has(7627123)) ? parseAcronisJson(obj) : null; /*key*/ /*lit:plan_name,planname,backup_size,task_id*/
    if (acronisB39) return acronisB39;

    // Datto RMM/BCDR JSON — needs alertType + deviceName + siteName
    const dattoB39 = ((K.has("deviceName")||K.has("device_name"))&&(K.has("alertType")||K.has("alert_type"))&&(K.has("description")||K.has("message")||K.has("priority")||K.has("severity"))) ? parseDattoJson(obj) : null; /*key*/
    if (dattoB39) return dattoB39;

    // GoSec Go SAST JSON — needs Issues[] + Stats
    const gosecB39 = ((K.has("Issues")||K.has("issues"))) ? parseGoSecJson(obj) : null; /*key*/
    if (gosecB39) return gosecB39;

    // ── Batch 38 JSON parsers — Cisco Secure, DNS/Email Auth, OCSF, Cloud IDS ───────

    // Cisco Stealthwatch JSON — needs alarm_type_name + severity + source_ip
    const stealthwatch = ((K.has("alarmTypeName")||K.has("alarm_type_name"))&&(K.has("alarm_id")||K.has("sourceIp")||K.has("source_ip"))&&(K.has("Severity")||K.has("severity"))) && (NG.has(6384737)) ? parseCiscoStealthwatchJson(obj) : null; /*key*/ /*lit:alarm_type_name,alarmtypename*/
    if (stealthwatch) return stealthwatch;

    // Cisco Threat Grid JSON — needs sha256 + score + verdict
    const threatGrid = ((K.has("md5")||K.has("sha256"))&&(K.has("score")||K.has("threat_score"))&&(K.has("analysis_id")||K.has("verdict"))) && (NG.has(7563361)||NG.has(7169077)) ? parseCiscoThreatGridJson(obj) : null; /*key*/ /*lit:sha256,md5*/
    if (threatGrid) return threatGrid;
      return undefined;
    };
    if (R[65] === 1) { const r = _part65(); if (r !== undefined) return r; }
    const _part66 = (): NormalizedLog | null | undefined => {

    // Microsoft Defender for IoT JSON — needs alert.title + alert.severity + deviceId
    const defenderIoT = parseMicrosoftDefenderIoTJson(obj);
    if (defenderIoT) return defenderIoT;

    // AWS IAM Access Analyzer JSON — needs finding.resourceType + isPublic/status
    const iamAnalyzer = parseAWSIAMAccessAnalyzerJson(obj);
    if (iamAnalyzer) return iamAnalyzer;

    // Google Cloud IDS JSON — needs finding.category + severity + networkInfo
    const cloudIDS = parseGoogleCloudIDSJson(obj);
    if (cloudIDS) return cloudIDS;

    // IBM X-Force Exchange JSON — needs type + score + ip/url/hash
    const xforce = ((K.has("assessment")||K.has("categoryDescriptions")||K.has("cats"))&&(K.has("assessment")||K.has("score"))&&(K.has("hash")||K.has("ip")||K.has("malware")||K.has("url"))) && (NG.has(7633264)||NG.has(6386547)) ? parseIBMXForceExchangeJson(obj) : null; /*key*/ /*lit:type,assessment*/
    if (xforce) return xforce;

    // Snyk OSS JSON — needs vulnerabilities[] + projectName
    const snykOSS = ((K.has("manageUrl")||K.has("packageManager")||K.has("projectName"))&&K.has("vulnerabilities")) ? parseSnykOSSJson(obj) : null; /*key*/
    if (snykOSS) return snykOSS;

    // AWS Security Lake OCSF JSON — needs activity_name + class_name + severity + cloud
    const secLake = ((K.has("activity_name")||K.has("class_name"))&&(K.has("cloud")||K.has("metadata"))&&(K.has("severity")||K.has("severity_id"))) && (NG.has(6382452)||NG.has(6515809)) ? parseAWSSecurityLakeJson(obj) : null; /*key*/ /*lit:activity_name,class_name*/
    if (secLake) return secLake;

    // ── Batch 37 JSON parsers — Incident Mgmt, AIOps, Network Traffic, SAST ────────

    // OpsGenie JSON webhook — needs alert.alertId + alert.priority
    const opsgenie = parseOpsGenieJson(obj);
    if (opsgenie) return opsgenie;

    // Splunk On-Call (VictorOps) JSON — needs message_type + entity_display_name
    const victorops = ((K.has("entity_display_name")||K.has("state_message"))&&(K.has("entity_id")||K.has("message_type"))) && (NG.has(7169395)||NG.has(6647412)) ? parseVictorOpsJson(obj) : null; /*key*/ /*lit:message_type,entity_id*/
    if (victorops) return victorops;

    // BigPanda AIOps incident JSON — needs incident.status + incident.id + description
    const bigpanda = parseBigPandaJson(obj);
    if (bigpanda) return bigpanda;

    // Freshservice ITSM JSON — needs ticket_id + ticket_subject
    const freshservice = parseFreshserviceJson(obj);
    if (freshservice) return freshservice;

    // BMC Helix ITSM JSON — needs Incident_Number + Priority + Summary
    const bmchelix = ((K.has("Priority")||K.has("Summary"))&&(K.has("Incident_Number")||K.has("Problem_Number")||K.has("Request_ID"))) && (NG.has(6909539)||NG.has(7497073)||NG.has(7369327)) ? parseBMCHelixJson(obj) : null; /*key*/ /*lit:incident_number,request_id,problem_number*/
    if (bmchelix) return bmchelix;

    // ntopng JSON alert — needs alert_type + severity + src_ip
    const ntopng = ((K.has("alert_entity")||K.has("alert_id")||K.has("cli_ip")||K.has("ifid")||K.has("ntopng"))&&(K.has("alert_entity")||K.has("alert_type"))&&(K.has("cli_host")||K.has("cli_ip")||K.has("src_ip"))) && (NG.has(6384741)) ? parseNtopngJson(obj) : null; /*key*/ /*lit:alert_type,alert_entity*/
    if (ntopng) return ntopng;

    // Arkime/Moloch PCAP session JSON — needs srcIp + dstIp + totBytes
    const arkime = ((K.has("destination")||K.has("dstIp"))&&(K.has("dstPort")||K.has("network")||K.has("totBytes"))&&(K.has("source")||K.has("srcIp"))) && (NG.has(7565923)||NG.has(7565173)) ? parseArkimeMolochJson(obj) : null; /*key*/ /*lit:srcip,source*/
    if (arkime) return arkime;

    // Semgrep SAST JSON — needs check_id + severity + path
    const semgrepB37 = (NG.has(6514789)||NG.has(7501164)) ? parseSemgrepJson(obj) : null; /*lit:check_id,rule_id*/
    if (semgrepB37) return semgrepB37;

    // GitLab security scan JSON — needs category + severity + name + location
    const gitlabSecB37 = ((K.has("gitlab_security")||K.has("identifiers")||K.has("location")||K.has("project_id")||K.has("scanner")||K.has("vulnerability_id"))&&(K.has("cve")||K.has("identifiers")||K.has("location"))&&(K.has("category")||K.has("scanner"))) && (NG.has(6513012)||NG.has(7562081)) ? parseGitLabSecurityJson(obj) : null; /*key*/ /*lit:category,scanner*/
    if (gitlabSecB37) return gitlabSecB37;

    // AWS DevOps Guru JSON — needs detail.insightId + insightSeverity
    const devopsGuruB37 = parseAWSDevOpsGuru(obj);
    if (devopsGuruB37) return devopsGuruB37;

    // ── Batch 36 JSON parsers — Container Security, K8s, IaC, VPN, Scanners ────────

    // Grype container vulnerability scanner JSON — needs matches[] + source.target
    const grype = (K.has("matches")&&K.has("source")) ? parseGrype(obj) : null; /*key*/
    if (grype) return grype;

    // NeuVector container security JSON — needs category + name + severity + workload_name
    const neuVector = ((K.has("cluster_name")||K.has("workload_name"))&&(K.has("category")||K.has("name"))&&(K.has("action")||K.has("severity"))) && (NG.has(6513012)||NG.has(7233901)) ? parseNeuVectorJson(obj) : null; /*key*/ /*lit:category,name*/
    if (neuVector) return neuVector;

    // StackRox / ACS JSON — needs alert.policy.name + alert.deployment
    const stackRox = parseStackRoxACS(obj);
    if (stackRox) return stackRox;

    // Harbor registry JSON webhook — needs type + event_data.repository
    const harbor = (K.has("event_data")&&(K.has("event_type")||K.has("type"))) && (NG.has(7633264)||NG.has(6649445)) ? parseHarborRegistry(obj) : null; /*key*/ /*lit:type,event_type*/
    if (harbor) return harbor;

    // kube-bench CIS benchmark JSON — needs Tests[] + Totals
    const kubeBench = ((K.has("Controls")||K.has("Tests"))&&(K.has("Controls")||K.has("Totals")||K.has("totals"))) ? parseKubeBench(obj) : null; /*key*/
    if (kubeBench) return kubeBench;

    // Terrascan IaC scanner JSON — needs results.violations[] or runs[].results[]
    const terrascan = ((K.has("results")||K.has("runs"))) && (NG.has(7497075)||NG.has(7501166)) ? parseTerrascan(obj) : null; /*key*/ /*lit:results,runs*/
    if (terrascan) return terrascan;

    // Kubescape k8s security JSON — needs summaryDetails or controlID + severity
    const kubescape = parseKubescape(obj);
    if (kubescape) return kubescape;

    // Nmap JSON output — needs nmaprun.host[].address + ports
    const nmap = parseNmapJson(obj);
    if (nmap) return nmap;
      return undefined;
    };
    if (R[66] === 1) { const r = _part66(); if (r !== undefined) return r; }
    const _part67 = (): NormalizedLog | null | undefined => {

    // ── Batch 35 JSON parsers — CSPM/IaC, MDM, AV, Secrets Mgmt, Vuln Mgmt ───────

    // Prowler JSON — needs CheckID + Status + Severity
    const prowler = ((K.has("CheckID")||K.has("check_id"))&&(K.has("Status")||K.has("status"))&&(K.has("Severity")||K.has("severity"))) && (NG.has(6514789)) ? parseProwlerJson(obj) : null; /*key*/ /*lit:checkid,check_id*/
    if (prowler) return prowler;

    // ScoutSuite JSON — needs rule + level + flagged_items + service
    const scoutsuite = ((K.has("flagged_items")||K.has("level"))&&(K.has("checked_items")||K.has("dashboard_name")||K.has("flagged_items")||K.has("path"))&&(K.has("account_id")||K.has("service"))) && (NG.has(7501164)||NG.has(7364980)) ? parseScoutSuite(obj) : null; /*key*/ /*lit:rule,path*/
    if (scoutsuite) return scoutsuite;

    // Checkov JSON — needs check_id + check_result + resource
    const checkov = ((K.has("check")||K.has("check_id"))&&(K.has("check_result")||K.has("result"))) && (NG.has(6514789)) ? parseCheckovJson(obj) : null; /*key*/ /*lit:check_id,check*/
    if (checkov) return checkov;

    // Rapid7 Nexpose JSON — needs title + severity + riskScore + asset
    const nexpose = ((K.has("cvssScore")||K.has("exploits")||K.has("malwareKits")||K.has("riskScore")||K.has("solution")||K.has("vulnerability"))&&(K.has("asset")||K.has("hostName")||K.has("ip"))&&(K.has("title")||K.has("vulnerability"))) && (NG.has(7498099)||NG.has(6518387)||NG.has(7562614)) ? parseNexpose(obj) : null; /*key*/ /*lit:riskscore,cvssscore,severity*/
    if (nexpose) return nexpose;

    // IBM MaaS360 JSON — needs device.deviceName + alertType
    const maas360 = ((K.has("alertType")||K.has("complianceState"))&&(K.has("device")||K.has("deviceName"))&&(K.has("billingId")||K.has("csn")||K.has("device")||K.has("maas360")||K.has("source")||K.has("vendor"))) && (NG.has(6579574)) ? parseMaaS360(obj) : null; /*key*/ /*lit:device,devicename*/
    if (maas360) return maas360;

    // Chef InSpec JSON — needs profiles[].controls[] + statistics
    const inspec = (K.has("profiles")&&(K.has("statistics")||K.has("version"))) ? parseChefInSpecJson(obj) : null; /*key*/
    if (inspec) return inspec;

    // Avast/AVG Business JSON — needs threatName + type + action
    const avast = (K.has("threatName")&&(K.has("action")||K.has("result"))&&(K.has("threatType")||K.has("type"))) && (NG.has(7628914)) ? parseAvastAVGJson(obj) : null; /*key*/ /*lit:threatname,threat_name*/
    if (avast) return avast;

    // Webroot Business JSON — needs threat + classification + host
    const webroot = ((K.has("classification")||K.has("detection_name")||K.has("md5"))&&(K.has("detection_name")||K.has("threat"))&&(K.has("host")||K.has("hostname")||K.has("machine"))) && (NG.has(6579572)||NG.has(6515809)||NG.has(7169077)) ? parseWebrootJson(obj) : null; /*key*/ /*lit:detection_name,classification,md5*/
    if (webroot) return webroot;

    // ── Batch 34 JSON parsers — SAST/DAST, DevSecOps, Observability ─────────────

    // Checkmarx SAST JSON — needs query.name + severity + status
    const checkmarx = ((K.has("query")||K.has("queryName"))&&(K.has("Status")||K.has("status"))&&(K.has("Severity")||K.has("severity"))) && (NG.has(7435621)) ? parseCheckmarxJson(obj) : null; /*key*/ /*lit:query,queryname*/
    if (checkmarx) return checkmarx;

    // Veracode JSON — needs issue_summary + severity (numeric)
    const veracode = ((K.has("flaw_details_link")||K.has("issueSummary")||K.has("issue_summary"))&&(K.has("issue_count")||K.has("severity"))) && (NG.has(6910835)||NG.has(6712417)) ? parseVeracode(obj) : null; /*key*/ /*lit:issue_summary,issuesummary,flaw_details_link*/
    if (veracode) return veracode;
      return undefined;
    };
    if (R[67] === 1) { const r = _part67(); if (r !== undefined) return r; }
    const _part68 = (): NormalizedLog | null | undefined => {

    // SonarQube JSON — needs rule + severity + type + component
    const sonarqube = parseSonarQube(obj);
    if (sonarqube) return sonarqube;

    // Fortify SSC JSON — needs kingdom + issueType + friority + analyzer
    const fortify = ((K.has("analyzer")||K.has("fullFileName"))&&(K.has("issueType")||K.has("kingdom"))&&(K.has("friority")||K.has("severity"))) && (NG.has(7039342)||NG.has(6910835)) ? parseFortifySSC(obj) : null; /*key*/ /*lit:kingdom,issuetype*/
    if (fortify) return fortify;

    // Contrast Security JSON — needs rule_name + severity + application.name
    const contrast = ((K.has("app_name")||K.has("application"))&&(K.has("ruleName")||K.has("rule_name"))&&(K.has("Severity")||K.has("severity"))) && (NG.has(7501164)) ? parseContrastSecurity(obj) : null; /*key*/ /*lit:rule_name,rulename*/
    if (contrast) return contrast;

    // GitHub Advanced Security JSON — needs alert.rule.id + alert.state + repository
    const ghas = parseGitHubAdvancedSecurity(obj);
    if (ghas) return ghas;
      return undefined;
    };
    if (R[68] === 1) { const r = _part68(); if (r !== undefined) return r; }
    const _part69 = (): NormalizedLog | null | undefined => {

    // GitGuardian JSON — needs detector_name + type + repository
    const gitguardian = ((K.has("detector_name")||K.has("policy_break_count"))&&(K.has("repository")||K.has("secret_hash"))&&(K.has("status")||K.has("type"))) && (NG.has(6579572)||NG.has(7368556)) ? parseGitGuardian(obj) : null; /*key*/ /*lit:detector_name,policy_break_count*/
    if (gitguardian) return gitguardian;

    // Trivy scan JSON — needs Results[].Vulnerabilities[]
    const trivy = (K.has("Results")&&(K.has("ArtifactName")||K.has("Results")||K.has("artifact_name"))) ? parseTrivyJson(obj) : null; /*key*/
    if (trivy) return trivy;

    // Dynatrace JSON — needs problemId + severity + title + status
    const dynatrace = ((K.has("ProblemID")||K.has("affectedEntities")||K.has("impactLevel")||K.has("problemId"))&&(K.has("Title")||K.has("impactLevel")||K.has("title"))&&(K.has("Severity")||K.has("severity")||K.has("status"))) && (NG.has(7369327)||NG.has(6909296)||NG.has(6383206)) ? parseDynatrace(obj) : null; /*key*/ /*lit:problemid,impactlevel,affectedentities*/
    if (dynatrace) return dynatrace;

    // Jira webhook JSON — needs issue.key + issue.fields.summary
    const jira = (K.has("issue")) && (NG.has(6910835)) ? parseJiraWebhook(obj) : null; /*key*/ /*lit:issue*/
    if (jira) return jira;

    // Mend/WhiteSource SCA JSON — needs vulnerability.name + product.name + library
    const mend = ((K.has("library")||K.has("product")||K.has("project"))&&(K.has("cve")||K.has("policy")||K.has("vulnerability"))&&(K.has("library")||K.has("policy")||K.has("product")||K.has("project")||K.has("vulnerability"))) ? parseMend(obj) : null; /*key*/
    if (mend) return mend;

    // ── Batch 33 JSON parsers — Email Security, PAM, Identity, Cloud Security ──

    // Proofpoint TAP JSON — needs threatType/classification + sender or messagesDelivered
    const ppTap = ((K.has("GUID")||K.has("messagesBlocked")||K.has("messagesDelivered")||K.has("recipient")||K.has("recipients")||K.has("sender"))&&(K.has("classification")||K.has("messagesBlocked")||K.has("messagesDelivered")||K.has("threatType")||K.has("threatsInfoMap"))) && (NG.has(7628914)||NG.has(6515809)||NG.has(7169395)) ? parseProofpointTAPJson(obj) : null; /*key*/ /*lit:threattype,classification,messagesdelivered,messagesblocked*/
    if (ppTap) return ppTap;

    // BeyondTrust PM JSON — needs policy_name + session_id/status
    const beyondtrust = ((K.has("PolicyName")||K.has("policy_name"))&&(K.has("SessionId")||K.has("Status")||K.has("session_id")||K.has("status"))) && (NG.has(7368556)) ? parseBeyondTrustJson(obj) : null; /*key*/ /*lit:policy_name,policyname*/
    if (beyondtrust) return beyondtrust;
      return undefined;
    };
    if (R[69] === 1) { const r = _part69(); if (r !== undefined) return r; }
    const _part70 = (): NormalizedLog | null | undefined => {

    // GCP Security Command Center JSON — needs finding.category + finding.severity
    const gcpSccB33 = parseGCPSecurityCommandCenter(obj);
    if (gcpSccB33) return gcpSccB33;

    // Ping Identity JSON — needs event.type + event.result + event.subject
    const pingId = parsePingIdentityJson(obj);
    if (pingId) return pingId;
      return undefined;
    };
    if (R[70] === 1) { const r = _part70(); if (r !== undefined) return r; }
    const _part71 = (): NormalizedLog | null | undefined => {

    // OneLogin detailed JSON — needs event_type_id + user_name
    const oneloginJson = ((K.has("actor_user_name")||K.has("user_name"))) && (NG.has(7697253)||NG.has(6382452)) ? parseOneLoginJson(obj) : null; /*key*/ /*lit:user_name,actor_user_name*/
    if (oneloginJson) return oneloginJson;

    // ── Batch 32 JSON parsers — SOAR, Threat Intelligence, Dark Web ────────

    // Siemplify / Chronicle SOAR JSON — needs caseId + severity + status + ruleName
    const siemplifyJson = ((K.has("alertId")||K.has("caseId")||K.has("case_id"))&&(K.has("displayId")||K.has("ruleName")||K.has("rule_name")||K.has("title"))&&K.has("status")) && (NG.has(6513011)||NG.has(6384741)) ? parseSiemplifyJson(obj) : null; /*key*/ /*lit:caseid,case_id,alertid*/
    if (siemplifyJson) return siemplifyJson;

    // Torq workflow JSON — needs workflow_id/workflow_name + trigger + status
    const torqJson = ((K.has("workflow_id")||K.has("workflow_name"))&&(K.has("actions_taken")||K.has("entity")||K.has("steps"))&&(K.has("status")||K.has("trigger"))) && (NG.has(7827314)) ? parseTorqJson(obj) : null; /*key*/ /*lit:workflow_id,workflow_name*/
    if (torqJson) return torqJson;

    // IBM Resilient SOAR JSON — needs id(number) + name + severity_code/severity + status
    const ibmResilientJson = (K.has("id")&&K.has("name")&&(K.has("phase_id")||K.has("status"))) ? parseIBMResilientJson(obj) : null; /*key*/
    if (ibmResilientJson) return ibmResilientJson;

    // Flashpoint threat intel JSON — needs alert_type + sources + severity + created_at
    const flashpointJson = ((K.has("community")||K.has("site")||K.has("sources"))&&(K.has("alert_type")||K.has("indicator_type"))&&(K.has("confidence")||K.has("created_at")||K.has("severity"))) && (NG.has(6384741)||NG.has(6909540)) ? parseFlashpointJson(obj) : null; /*key*/ /*lit:alert_type,indicator_type*/
    if (flashpointJson) return flashpointJson;

    // Cybersixgill dark web JSON — needs alert_name + threat_type + site + severity
    const cybersixgillJson = ((K.has("community_name")||K.has("site"))&&K.has("threat_type")&&K.has("alert_name")) ? parseCybersixgillJson(obj) : null; /*key*/
    if (cybersixgillJson) return cybersixgillJson;

    // Anomali ThreatStream JSON — needs itype + value + confidence(number)
    const anomaliJson = ((K.has("indicator_type")||K.has("itype"))&&(K.has("indicator")||K.has("value"))&&(K.has("confidence")||K.has("severity"))) && (NG.has(6911097)||NG.has(6909540)) ? parseAnomaliJson(obj) : null; /*key*/ /*lit:itype,indicator_type*/
    if (anomaliJson) return anomaliJson;

    // ThreatQ JSON — needs type + value + score(number) + sources/attributes
    const threatQJson = (K.has("value")&&(K.has("attributes")||K.has("related_incidents")||K.has("sources"))&&(K.has("score")||K.has("status"))) ? parseThreatQJson(obj) : null; /*key*/
    if (threatQJson) return threatQJson;

    // ZeroFox social media threat JSON — needs alert_id(number) + entity_name + network
    const zeroFoxJson = ((K.has("entity_name")||K.has("entity_term"))&&K.has("alert_id")&&(K.has("alert_type")||K.has("network"))) && (NG.has(6384741)) ? parseZeroFoxJson(obj) : null; /*key*/ /*lit:alert_id*/
    if (zeroFoxJson) return zeroFoxJson;

    // ── Batch 31 JSON parsers — IoT/OT Security, NAC, Breach Simulation ────

    // Armis API alert JSON — needs title + severity + device.name/ipAddress + category
    const armisJson = (K.has("title")&&(K.has("activityUUIDs")||K.has("armis")||K.has("connectionIds")||K.has("device")||K.has("deviceIds"))&&(K.has("category")||K.has("status"))) ? parseArmisJson(obj) : null; /*key*/
    if (armisJson) return armisJson;

    // Asimily medical IoT JSON — needs alert_type + device + severity/risk_score
    const asimilyJson = ((K.has("asimily")||K.has("device_class")||K.has("device_type")||K.has("mds_score"))&&(K.has("alert_type")||K.has("device_class"))&&(K.has("device")||K.has("device_name"))) && (NG.has(6384741)||NG.has(6579574)) ? parseAsimilyJson(obj) : null; /*key*/ /*lit:alert_type,device_class*/
    if (asimilyJson) return asimilyJson;

    // FortiNAC JSON — needs event_type/nac_event + mac/host_name + action/policy
    const fortinacJson = ((K.has("host_name")||K.has("mac"))&&(K.has("event_type")||K.has("nac_event"))&&(K.has("action")||K.has("policy"))) && (NG.has(6649445)||NG.has(7233891)) ? parseFortinacJson(obj) : null; /*key*/ /*lit:event_type,nac_event*/
    if (fortinacJson) return fortinacJson;

    // Trellix NX JSON — needs alert_type + severity + src_ip + malware/signature
    const trellixNXJson = ((K.has("cnc_host")||K.has("malware")||K.has("signature"))&&K.has("alert_type")&&(K.has("srcIp")||K.has("src_ip"))) ? parseTrellixNXJson(obj) : null; /*key*/
    if (trellixNXJson) return trellixNXJson;

    // Orca Security JSON — needs type_string + state.severity + asset_id/cloud_provider
    const orcaSecurityJson = (K.has("type_string")&&(K.has("asset_id")||K.has("cloud_provider"))&&K.has("state")) ? parseOrcaSecurityJson(obj) : null; /*key*/
    if (orcaSecurityJson) return orcaSecurityJson;

    // AttackIQ BAS JSON — needs scenario_name/test_name + result + technique_id
    const attackIQJson = (K.has("technique_id")&&(K.has("scenario_name")||K.has("test_name"))&&K.has("result")) && (NG.has(7562085)||NG.has(7628147)) ? parseAttackIQJson(obj) : null; /*key*/ /*lit:scenario_name,test_name*/
    if (attackIQJson) return attackIQJson;

    // SafeBreach JSON — needs test_name + result + tactic/technique/attack_surface
    const safeBreachJson = (K.has("test_name")&&(K.has("attack_surface")||K.has("tactic")||K.has("technique"))&&K.has("result")) ? parseSafeBreachJson(obj) : null; /*key*/
    if (safeBreachJson) return safeBreachJson;

    // Mandiant JSON — needs indicator/alert_type + confidence/threat_rating + id
    const mandiantJson = ((K.has("id")||K.has("mandiant_id"))&&(K.has("alert_type")||K.has("indicator")||K.has("type"))&&(K.has("confidence")||K.has("severity")||K.has("threat_rating"))) && (NG.has(6909540)||NG.has(6384741)||NG.has(7633264)) ? parseMandiantJson(obj) : null; /*key*/ /*lit:indicator,alert_type,type*/
    if (mandiantJson) return mandiantJson;

    // ── Batch 30 JSON parsers — Data Governance, IGA, Asset Management ────

    // Varonis DatAlert JSON — needs alert_name/rule_name + user_name/by_user + severity
    const varonisJson = ((K.has("AlertName")||K.has("RuleName")||K.has("alert_name")||K.has("rule_name"))&&(K.has("ByUser")||K.has("UserName")||K.has("actor")||K.has("by_user")||K.has("user_name"))&&(K.has("AlertId")||K.has("Severity")||K.has("alert_id")||K.has("severity"))) && (NG.has(6384741)||NG.has(7501164)) ? parseVaronisJson(obj) : null; /*key*/ /*lit:alert_name,rule_name*/
    if (varonisJson) return varonisJson;

    // Netwrix Auditor JSON — needs ObjectType + Action + Who + Where
    const netwrixJson = (K.has("ObjectType")&&K.has("Where")&&K.has("Who")) ? parseNetwrixJson(obj) : null; /*key*/
    if (netwrixJson) return netwrixJson;

    // IBM Guardium JSON — needs policyName/categoryName + dbUser + serverHostname
    const ibmGuardiumJson = ((K.has("dbUser")||K.has("db_user"))&&(K.has("serverHost")||K.has("serverHostname")||K.has("serverIp")||K.has("server_hostname")||K.has("server_ip"))&&(K.has("categoryName")||K.has("policyName"))) && (NG.has(7368556)||NG.has(6513012)) ? parseIBMGuardiumJson(obj) : null; /*key*/ /*lit:policyname,categoryname*/
    if (ibmGuardiumJson) return ibmGuardiumJson;

    // Silverfort JSON — needs resource + risk_level + user/user_upn + action
    const silverfortJson = (K.has("risk_level")&&K.has("resource")&&(K.has("user")||K.has("user_upn"))) ? parseSilverfortJson(obj) : null; /*key*/
    if (silverfortJson) return silverfortJson;

    // Saviynt IGA JSON — needs task_type + username + endpoint
    const saviyntJson = ((K.has("certificationid")||K.has("task_type"))&&(K.has("endpoint")||K.has("system_name"))&&(K.has("requestedFor")||K.has("user_name")||K.has("username"))) && (NG.has(7627123)||NG.has(6514034)) ? parseSaviyntJson(obj) : null; /*key*/ /*lit:task_type,certificationid*/
    if (saviyntJson) return saviyntJson;

    // Bitsight security rating JSON — needs rating/finding_type + company + severity
    const bitsightJson = ((K.has("company")||K.has("company_name"))&&(K.has("finding_type")||K.has("rating"))&&(K.has("evidence_key")||K.has("rating_date")||K.has("severity"))) && (NG.has(7496052)||NG.has(6711662)) ? parseBitsightJson(obj) : null; /*key*/ /*lit:rating,finding_type*/
    if (bitsightJson) return bitsightJson;

    // Axonius asset management JSON — needs compliance_status/policy_name + asset_type
    const axoniusJson = ((K.has("enforcement_id")||K.has("query_id"))&&(K.has("adapter_name")||K.has("axonius_version")||K.has("device_id"))) && (NG.has(6387823)||NG.has(6579574)||NG.has(6382689)) ? parseAxoniusJson(obj) : null; /*key*/ /*lit:axonius_version,device_id,adapter_name*/
    if (axoniusJson) return axoniusJson;

    // RunZero network discovery JSON — needs change_type + asset.addresses/name
    const runZeroJson = (K.has("asset")&&(K.has("asset")||K.has("change_type"))&&(K.has("asset")||K.has("type"))) && (NG.has(6514785)||NG.has(6386547)) ? parseRunZeroJson(obj) : null; /*key*/ /*lit:change_type,asset*/
    if (runZeroJson) return runZeroJson;

    // ── Batch 28 JSON parsers — Windows Security Event formats ──────────────

    // NXLog Windows Event JSON — needs EventID(number) + Channel/SourceName + EventData
    const nxlogWinEvent = ((K.has("Channel")||K.has("SourceName"))&&(K.has("EventData")||K.has("Message"))&&K.has("EventID")) && (NG.has(6649445)) ? parseNXLogWindowsEvent(obj) : null; /*key*/ /*lit:eventid*/
    if (nxlogWinEvent) return nxlogWinEvent;

    // Elastic Agent / Winlogbeat ECS Windows event — needs event.code + winlog.channel + winlog.event_data
    const elasticAgentWin = (K.has("winlog")&&K.has("event")) ? parseElasticAgentWindowsEvent(obj) : null; /*key*/
    if (elasticAgentWin) return elasticAgentWin;

    // Microsoft Sentinel SecurityEvent — needs EventID(number) + Computer + Activity + Account
    const sentinelSecEvent = ((K.has("Account")||K.has("SubjectAccount")||K.has("TargetAccount"))&&K.has("Activity")&&K.has("Computer")) && (NG.has(6649445)) ? parseMicrosoftSentinelSecurityEvent(obj) : null; /*key*/ /*lit:eventid*/
    if (sentinelSecEvent) return sentinelSecEvent;

    // Windows Defender JSON — needs ThreatName/ThreatID + ComputerName + SeverityName/ActionName
    const winDefenderJson = ((K.has("ActionName")||K.has("DetectionSource")||K.has("SeverityName"))&&(K.has("ThreatID")||K.has("ThreatName"))&&(K.has("Computer")||K.has("ComputerName"))) && (NG.has(7628914)) ? parseWindowsDefenderJson(obj) : null; /*key*/ /*lit:threatname,threatid*/
    if (winDefenderJson) return winDefenderJson;

    // Windows RDP event JSON — needs EventID in RDP set + IpAddress/ClientAddress/SessionID
    const winRDPEvent = ((K.has("ClientAddress")||K.has("IpAddress")||K.has("SessionID"))&&K.has("EventID")) && (NG.has(6649445)) ? parseWindowsRDPEvent(obj) : null; /*key*/ /*lit:eventid*/
    if (winRDPEvent) return winRDPEvent;
      return undefined;
    };
    if (R[71] === 1) { const r = _part71(); if (r !== undefined) return r; }
    const _part72 = (): NormalizedLog | null | undefined => {

    // Windows Service event JSON — needs EventID in {4697,7045,7040} + ServiceName
    const winServiceEvent = ((K.has("ServiceName")||K.has("param1"))&&K.has("EventID")) && (NG.has(6649445)) ? parseWindowsServiceEvent(obj) : null; /*key*/ /*lit:eventid*/
    if (winServiceEvent) return winServiceEvent;

    // Windows Scheduled Task event JSON — needs EventID in {4698-4702} + TaskName
    const winSchedTaskEvent = (K.has("TaskName")&&K.has("EventID")) && (NG.has(6649445)) ? parseWindowsScheduledTaskEvent(obj) : null; /*key*/ /*lit:eventid*/
    if (winSchedTaskEvent) return winSchedTaskEvent;

    // Windows GPO event JSON — needs EventID in {4819,6144,6145} + Computer
    const winGPOEvent = (K.has("EventID")&&(K.has("Computer")||K.has("ComputerName")||K.has("hostname"))) && (NG.has(6649445)) ? parseWindowsGPOEvent(obj) : null; /*key*/ /*lit:eventid*/
    if (winGPOEvent) return winGPOEvent;

    // ── Batch 27 JSON parsers — More Endpoint & Email Security ──────────────

    // Harfanglab EDR JSON — needs agent_id + rule.name + rule.score/process.name
    const harfanglabJson = (K.has("agent_id")&&K.has("rule")&&(K.has("process")||K.has("rule"))) ? parseHarfanglabJson(obj) : null; /*key*/
    if (harfanglabJson) return harfanglabJson;

    // Cynet 360 JSON — needs alert_type + endpoint_name + threat_name/cynet_id
    const cynet360Json = (K.has("endpoint_name")&&(K.has("cynet_id")||K.has("threat_name"))&&K.has("alert_type")) ? parseCynet360Json(obj) : null; /*key*/
    if (cynet360Json) return cynet360Json;

    // Blackpoint Cyber MDR JSON — needs incident_id + threat_type + endpoint/hostname
    const blackpointCyberJson = (K.has("threat_type")&&(K.has("endpoint")||K.has("hostname"))&&K.has("incident_id")) ? parseBlackpointCyberJson(obj) : null; /*key*/
    if (blackpointCyberJson) return blackpointCyberJson;

    // Check Point Harmony Endpoint JSON — needs blade=Anti-Bot|Anti-Virus|Threat Emulation + protection_name
    const checkPointHarmonyJson = (K.has("protection_name")&&K.has("blade")) ? parseCheckPointHarmonyJson(obj) : null; /*key*/
    if (checkPointHarmonyJson) return checkPointHarmonyJson;

    // Sublime Security JSON — needs rule.name + action + message.from.email/sender
    const sublimeSecurityJson = ((K.has("from_address")||K.has("message")||K.has("sender"))&&K.has("rule")&&K.has("action")) ? parseSublimeSecurityJson(obj) : null; /*key*/
    if (sublimeSecurityJson) return sublimeSecurityJson;

    // Cofense Triage JSON — needs report_id + threat_type + reporter/reporter_email
    const cofenseJson = ((K.has("reporter")||K.has("reporter_email"))&&K.has("report_id")&&K.has("threat_type")) ? parseCofenseJson(obj) : null; /*key*/
    if (cofenseJson) return cofenseJson;

    // Ironscales JSON — needs incident_id + threat_type + mailbox/recipient
    const ironscalesJson = ((K.has("incident_id")||K.has("ironscales_version")||K.has("threat_verdict"))) && (NG.has(6910575)||NG.has(6909539)||NG.has(7628914)) ? parseIronscalesJson(obj) : null; /*key*/ /*lit:ironscales_version,incident_id,threat_verdict*/
    if (ironscalesJson) return ironscalesJson;

    // Sekoia.io XDR JSON — needs rule.uuid + rule.name + severity/status
    const sekoiaIOJson = (K.has("rule")&&(K.has("severity")||K.has("status"))) ? parseSekoiaIOJson(obj) : null; /*key*/
    if (sekoiaIOJson) return sekoiaIOJson;

    // ── Batch 26 JSON parsers — Endpoint Security ────────────────────────────

    // CrowdStrike Falcon Streaming API JSON — needs metadata.eventType + event.ComputerName
    const crowdStrikeFalconJson = (K.has("metadata")&&K.has("event")) ? parseCrowdStrikeFalconJson(obj) : null; /*key*/
    if (crowdStrikeFalconJson) return crowdStrikeFalconJson;

    // CrowdStrike Spotlight JSON — needs cve.id starting with CVE- + host_info.hostname + status
    const crowdStrikeSpotlightJson = (K.has("host_info")&&K.has("cve")&&K.has("status")) ? parseCrowdStrikeSpotlightJson(obj) : null; /*key*/
    if (crowdStrikeSpotlightJson) return crowdStrikeSpotlightJson;

    // CrowdStrike Identity Protection JSON — needs alertType + identity.primaryDisplayName + riskScore
    const crowdStrikeIdentityJson = (K.has("identity")&&(K.has("alertType")||K.has("detectionType"))&&(K.has("riskScore")||K.has("severity"))) && (NG.has(6384741)||NG.has(6579572)) ? parseCrowdStrikeIdentityJson(obj) : null; /*key*/ /*lit:alerttype,detectiontype*/
    if (crowdStrikeIdentityJson) return crowdStrikeIdentityJson;

    // Cortex XDR alert JSON — needs alert_id + name + severity + endpoint_name/host_ip
    const cortexXDRJson = ((K.has("endpoint_name")||K.has("host_ip"))&&K.has("alert_id")&&K.has("name")) ? parseCortexXDRJson(obj) : null; /*key*/
    if (cortexXDRJson) return cortexXDRJson;

    // Trellix EDR JSON — needs ruleName + deviceName + deviceIp + severity=s1-s5
    const trellixEDRJson = (K.has("deviceIp")&&(K.has("ruleId")||K.has("ruleName"))&&K.has("deviceName")) && (NG.has(7501164)) ? parseTrellixEDR(obj) : null; /*key*/ /*lit:rulename,ruleid*/
    if (trellixEDRJson) return trellixEDRJson;

    // Trellix Helix / XDR JSON — needs rule_name + event_type + severity + status
    const trellixHelixJson = (K.has("rule_name")&&(K.has("dst_ip")||K.has("id")||K.has("src_ip"))&&K.has("event_type")) ? parseTrellixHelixJson(obj) : null; /*key*/
    if (trellixHelixJson) return trellixHelixJson;

    // Morphisec MTD JSON — needs alert_type + host + status=blocked|detected
    const morphisecJson = ((K.has("process")||K.has("technique"))&&K.has("host")&&K.has("alert_type")) ? parseMorphisecJson(obj) : null; /*key*/
    if (morphisecJson) return morphisecJson;

    // Velociraptor DFIR JSON — needs client_id starting with C. + flow_id + artifact
    const velociraptorJson = (K.has("flow_id")&&K.has("artifact")&&K.has("client_id")) ? parseVelociraptorJson(obj) : null; /*key*/
    if (velociraptorJson) return velociraptorJson;

    // ── Batch 25 JSON parsers ────────────────────────────────────────────────

    // GCP Cloud Armor JSON — needs jsonPayload.securityPolicy + outcomeReason
    const gcpCloudArmorJson = (K.has("jsonPayload")) && (NG.has(6976367)) ? parseGCPCloudArmorJson(obj) : null; /*key*/ /*lit:jsonpayload*/
    if (gcpCloudArmorJson) return gcpCloudArmorJson;

    // MongoDB Atlas audit JSON — needs atype + param.user + param.db + ts.$date
    const mongoAtlasJson = (K.has("atype")&&K.has("param")&&(K.has("timestamp")||K.has("ts"))) ? parseMongoDBAtlasJson(obj) : null; /*key*/
    if (mongoAtlasJson) return mongoAtlasJson;

    // MySQL Enterprise Audit JSON — needs class=connection|query + event + account.user
    const mysqlAuditJson = (K.has("class")&&(K.has("account")||K.has("login"))&&K.has("event")) ? parseMySQLAuditJson(obj) : null; /*key*/
    if (mysqlAuditJson) return mysqlAuditJson;

    // PostgreSQL pgAudit JSON — needs type=SESSION|OBJECT + subtype + role
    const pgAuditJson = (K.has("subtype")&&(K.has("role")||K.has("session_line_num")||K.has("statement"))&&K.has("type")) ? parsePostgreSQLAuditJson(obj) : null; /*key*/
    if (pgAuditJson) return pgAuditJson;

    // GCP Cloud Run request JSON — needs resource.type=cloud_run_revision + httpRequest.status
    const gcpCloudRunJson = ((K.has("httpRequest")||K.has("jsonPayload"))&&K.has("resource")) ? parseGCPCloudRun(obj) : null; /*key*/
    if (gcpCloudRunJson) return gcpCloudRunJson;

    // MSSQL Extended Events JSON — needs name=sql_statement|login_failed + server_principal_name
    const mssqlExtEventsJson = ((K.has("server_principal_name")||K.has("session_server_principal_name"))&&K.has("timestamp")&&K.has("name")) ? parseMSSQLExtEventsJson(obj) : null; /*key*/
    if (mssqlExtEventsJson) return mssqlExtEventsJson;

    // Grafana Loki push batch JSON — needs streams[].stream.job + streams[].values[]
    const lokiJson = (K.has("streams")) ? parseGrafanaLokiJson(obj) : null; /*key*/
    if (lokiJson) return lokiJson;

    // OpenTelemetry span JSON (OTLP) — needs resourceSpans[].scopeSpans[].spans[]
    const otelJson = (K.has("resourceSpans")) ? parseOpenTelemetryJson(obj) : null; /*key*/
    if (otelJson) return otelJson;

    // ── Batch 24 JSON parsers ────────────────────────────────────────────────

    // Kaspersky KSC/KES event JSON — needs computer + event + detectionResult
    const kasperskyJson = (K.has("computer")&&(K.has("description")||K.has("threatName"))&&K.has("event")) ? parseKasperskyJson(obj) : null; /*key*/
    if (kasperskyJson) return kasperskyJson;

    // AWS Macie finding JSON — needs type starting with SensitiveData: + severity.description
    const awsMacieJson = ((K.has("accountId")||K.has("resourcesAffected"))&&K.has("type")&&K.has("severity")) ? parseAWSMacieJson(obj) : null; /*key*/
    if (awsMacieJson) return awsMacieJson;

    // AWS Inspector v2 finding JSON — needs findingArn + type=PACKAGE_VULNERABILITY + severity
    const awsInspectorJson = (K.has("findingArn")&&K.has("type")&&K.has("severity")) ? parseAWSInspectorJson(obj) : null; /*key*/
    if (awsInspectorJson) return awsInspectorJson;
      return undefined;
    };
    if (R[72] === 1) { const r = _part72(); if (r !== undefined) return r; }
    const _part73 = (): NormalizedLog | null | undefined => {

    // AWS Network Firewall alert JSON — needs firewall_name + event.alert.action
    const awsNFWJson = (K.has("firewall_name")&&K.has("event")) ? parseAWSNetworkFirewallJson(obj) : null; /*key*/
    if (awsNFWJson) return awsNFWJson;

    // Azure Key Vault diagnostic JSON — needs operationName=SecretGet|KeyCreate + resultType
    const azureKVJson = (K.has("resultType")&&(K.has("callerIpAddress")||K.has("resourceId"))&&K.has("operationName")) ? parseAzureKeyVaultJson(obj) : null; /*key*/
    if (azureKVJson) return azureKVJson;

    // Azure Front Door WAF JSON — needs properties.clientIp + properties.action=Block|Log
    const azureFDJson = (K.has("properties")) ? parseAzureFrontDoorJson(obj) : null; /*key*/
    if (azureFDJson) return azureFDJson;

    // Cisco FMC event JSON — needs eventType=Intrusion|Connection|Malware + srcIp
    const ciscoFMCJson = (K.has("srcIp")&&(K.has("priority")||K.has("ruleId"))&&K.has("eventType")) ? parseCiscoFMCJson(obj) : null; /*key*/
    if (ciscoFMCJson) return ciscoFMCJson;

    // CloudFront real-time log JSON — needs c-ip + cs-method + cs-host + sc-status
    const cloudFrontJson = (K.has("c-ip")&&K.has("cs-host")&&K.has("cs-method")) ? parseCloudFrontJson(obj) : null; /*key*/
    if (cloudFrontJson) return cloudFrontJson;

    // ── Batch 23 JSON parsers ────────────────────────────────────────────────

    // AlgoSec firewall change analysis — needs changeRequestId + deviceName + riskLevel
    const algoSec = (K.has("riskLevel")&&(K.has("changeRequestId")||K.has("requestId"))&&K.has("deviceName")) && (NG.has(6514785)||NG.has(7497073)) ? parseAlgoSec(obj) : null; /*key*/ /*lit:changerequestid,requestid*/
    if (algoSec) return algoSec;

    // FireMon Security Intelligence rule analysis — needs ruleId + device + risk/violations
    const fireMon = ((K.has("hitCount")||K.has("risk")||K.has("violations"))&&K.has("ruleId")&&K.has("device")) ? parseFireMon(obj) : null; /*key*/
    if (fireMon) return fireMon;

    // Rapid7 InsightVM / Nexpose scan result — needs type=site-scan + vulnerabilities.critical
    const insightVM = (K.has("vulnerabilities")&&K.has("status")&&K.has("type")) && (NG.has(7763308)) ? parseInsightVM(obj) : null; /*key*/ /*lit:vulnerabilities*/
    if (insightVM) return insightVM;

    // OpenStack Keystone CADF audit — needs typeURI containing cloud/audit + action + outcome
    const osKeystoneJson = (K.has("typeURI")&&K.has("initiator")&&K.has("outcome")) ? parseOpenStackKeystoneJson(obj) : null; /*key*/
    if (osKeystoneJson) return osKeystoneJson;

    // Proxmox VE task JSON — needs upid starting with UPID: + type + status
    const proxmoxJson = (K.has("upid")&&(K.has("status")||K.has("type"))) ? parseProxmoxJson(obj) : null; /*key*/
    if (proxmoxJson) return proxmoxJson;

    // VMware vCenter event JSON — needs event_type ending in Event + userName + vm.name
    const vCenterJson = ((K.has("datacenter")||K.has("vm"))&&K.has("userName")&&K.has("event_type")) ? parseVMwarevCenter(obj) : null; /*key*/
    if (vCenterJson) return vCenterJson;

    // Cohesity DataProtect alert JSON — needs alertType + severity=kCritical|kWarning + alertState
    const cohesityJson = (K.has("alertState")&&K.has("alertType")&&K.has("severity")) ? parseCohesityJson(obj) : null; /*key*/
    if (cohesityJson) return cohesityJson;

    // Nessus / Tenable.io scan summary JSON — needs scan_id + hosts[] + critical/high vuln counts
    const nessusScanJson = (K.has("hosts")&&(K.has("critical")||K.has("high"))&&K.has("scan_id")) ? parseNessusScanJson(obj) : null; /*key*/
    if (nessusScanJson) return nessusScanJson;

    // ── Batch 22 JSON parsers ────────────────────────────────────────────────

    // Check Point CloudGuard/Harmony alert — needs blade + verdict=Malicious|Suspicious
    const cpCloudGuard = (K.has("blade")&&K.has("verdict")&&(K.has("action")||K.has("matchedKey"))) ? parseCheckPointCloudGuard(obj) : null; /*key*/
    if (cpCloudGuard) return cpCloudGuard;

    // Sophos Intercept X / EDR alert — needs endpoint_id + type starting with Event::Endpoint
    const sophosInterceptX = (K.has("endpoint_hostname")&&K.has("endpoint_id")&&K.has("type")) ? parseSophosInterceptX(obj) : null; /*key*/
    if (sophosInterceptX) return sophosInterceptX;

    // Winlogbeat / ECS Windows event — needs winlog.event_id + winlog.channel
    const winlogbeat = (K.has("winlog")) && (NG.has(7825774)) ? parseWinlogbeat(obj) : null; /*key*/ /*lit:winlog*/
    if (winlogbeat) return winlogbeat;

    // Shodan host data — needs ip_str + ports[] (Array)
    const shodanHost = (K.has("ports")&&K.has("ip_str")&&(K.has("country_name")||K.has("org")||K.has("os"))) ? parseShodanHost(obj) : null; /*key*/
    if (shodanHost) return shodanHost;

    // Censys host data — needs ip + services[].port + services[].service_name
    const censysHost = (K.has("services")&&K.has("ip")) ? parseCensysHost(obj) : null; /*key*/
    if (censysHost) return censysHost;

    // Pulsedive threat intel — needs indicator + type=ip|domain|url + risk level
    const pulsedive = (K.has("risk")&&K.has("indicator")&&K.has("type")) ? parsePulsedive(obj) : null; /*key*/
    if (pulsedive) return pulsedive;

    // FortiSIEM incident JSON — needs incidentId + ruleName + status=active|cleared
    const fortiSIEMJson = ((K.has("device_group")||K.has("rule_name"))&&(K.has("fortisiem_version")||K.has("incident_id")||K.has("phCustId"))) && (NG.has(6713202)||NG.has(6909539)||NG.has(7366755)) ? parseFortiSIEMJson(obj) : null; /*key*/ /*lit:fortisiem_version,incident_id,phcustid*/
    if (fortiSIEMJson) return fortiSIEMJson;

    // Microsoft Defender for Endpoint alert — needs machineId + computerDnsName + severity
    const msDefenderEP = (K.has("computerDnsName")&&K.has("machineId")&&(K.has("alertType")||K.has("detectionSource"))) ? parseMSDefenderEndpoint(obj) : null; /*key*/
    if (msDefenderEP) return msDefenderEP;

    // ── Batch 21 JSON parsers ────────────────────────────────────────────────

    // AbuseIPDB IP check — needs data.ipAddress + data.abuseConfidenceScore
    const abuseIPDB = (K.has("data")) ? parseAbuseIPDB(obj) : null; /*key*/
    if (abuseIPDB) return abuseIPDB;

    // GreyNoise IP context — needs ip + noise + classification
    const greyNoise = (K.has("noise")&&(K.has("first_seen")||K.has("last_seen"))&&K.has("classification")) ? parseGreyNoise(obj) : null; /*key*/
    if (greyNoise) return greyNoise;

    // VirusTotal file/URL report — needs data.attributes.last_analysis_stats + data.type
    const virusTotal = (K.has("data")) && (NG.has(6578548)) ? parseVirusTotal(obj) : null; /*key*/ /*lit:data*/
    if (virusTotal) return virusTotal;

    // AlienVault OTX pulse indicator — needs indicator + type + pulse_info.count
    const alienVaultOTX = ((K.has("pulse_info")||K.has("reputation"))&&K.has("indicator")&&K.has("type")) ? parseAlienVaultOTX(obj) : null; /*key*/
    if (alienVaultOTX) return alienVaultOTX;

    // Oracle Cloud OCI audit event JSON — needs eventType starting with com.oraclecloud
    const ociAuditJson = (K.has("data")&&K.has("eventType")) ? parseOCIAuditJson(obj) : null; /*key*/
    if (ociAuditJson) return ociAuditJson;

    // Tencent Cloud CloudAudit event JSON — needs EventName + SourceIPAddress + ActionType
    const tencentCloudJson = (K.has("SourceIPAddress")&&K.has("ActionType")&&K.has("EventName")) ? parseTencentCloudJson(obj) : null; /*key*/
    if (tencentCloudJson) return tencentCloudJson;

    // IBM Cloud Activity Tracker event JSON — needs action + outcome + initiator.id + target.id
    const ibmCloudJson = (K.has("initiator")&&K.has("outcome")&&K.has("target")) ? parseIBMCloudJson(obj) : null; /*key*/
    if (ibmCloudJson) return ibmCloudJson;

    // Lookout Mobile Security alert JSON — needs deviceId + threat.name + platform=iOS|Android
    const lookout = (K.has("platform")&&K.has("deviceId")&&K.has("threat")) ? parseLookout(obj) : null; /*key*/
    if (lookout) return lookout;

    // ── Batch 20 JSON parsers ────────────────────────────────────────────────

    // JFrog Xray vulnerability JSON — needs issues[].severity + artifacts[]
    const jfrogXrayJson = (K.has("artifacts")&&K.has("issues")) ? parseJFrogXrayJson(obj) : null; /*key*/
    if (jfrogXrayJson) return jfrogXrayJson;
      return undefined;
    };
    if (R[73] === 1) { const r = _part73(); if (r !== undefined) return r; }
    const _part74 = (): NormalizedLog | null | undefined => {

    // Sonatype Nexus IQ policy violation JSON — needs applicationId + policyName + threatLevel(number)
    const sonatypeNexusJson = (K.has("threatLevel")&&K.has("applicationId")&&(K.has("componentName")||K.has("stage"))) ? parseSonatypeNexusJson(obj) : null; /*key*/
    if (sonatypeNexusJson) return sonatypeNexusJson;

    // ── Batch 19 JSON parsers ────────────────────────────────────────────────

    // Zabbix alert — needs triggerName + hostName + severity
    const zabbixJson = (K.has("triggerName")&&K.has("hostName")&&K.has("severity")) ? parseZabbixJson(obj) : null; /*key*/
    if (zabbixJson) return zabbixJson;

    // Nagios/Icinga monitoring — needs state + host + message + type=SERVICE|HOST
    const nagiosJson = (K.has("message")&&K.has("host")&&K.has("state")) ? parseNagiosJson(obj) : null; /*key*/
    if (nagiosJson) return nagiosJson;

    // AWS Security Hub finding — needs SchemaVersion=2018-10-08 + Id + Severity
    const awsShFinding = (K.has("Id")&&K.has("SchemaVersion")&&K.has("Severity")) ? parseAWSSecurityHubFinding(obj) : null; /*key*/
    if (awsShFinding) return awsShFinding;

    // Azure Defender for Cloud alert — needs AlertType + AlertName + CompromisedEntity
    const azureDefCloud = (K.has("CompromisedEntity")&&K.has("AlertType")&&K.has("AlertName")) ? parseAzureDefenderCloud(obj) : null; /*key*/
    if (azureDefCloud) return azureDefCloud;

    // GCP Security Command Center finding — needs category + severity + resourceName + findings/ in name
    const gcpSccFinding = (K.has("resourceName")&&(K.has("createTime")||K.has("updateTime"))&&K.has("category")) ? parseGCPSCCFinding(obj) : null; /*key*/
    if (gcpSccFinding) return gcpSccFinding;

    // DigitalOcean audit event — needs actor.name + action.type + action.resource_type
    const digitalOcean = (K.has("actor")&&K.has("action")) && (NG.has(6382452)) ? parseDigitalOcean(obj) : null; /*key*/ /*lit:actor*/
    if (digitalOcean) return digitalOcean;

    // Linode/Akamai Cloud audit event — needs action + created + username + entity.type
    const linode = (K.has("created")&&K.has("entity")&&K.has("username")) ? parseLinode(obj) : null; /*key*/
    if (linode) return linode;

    // Sumo Logic infrastructure alert — needs alertType + monitorType (excludes signalId/ruleId)
    const sumoInfra = (K.has("monitorType")&&K.has("alertType")&&K.has("name")) ? parseSumoInfra(obj) : null; /*key*/
    if (sumoInfra) return sumoInfra;
      return undefined;
    };
    if (R[74] === 1) { const r = _part74(); if (r !== undefined) return r; }
    const _part75 = (): NormalizedLog | null | undefined => {

    // ── Batch 18 JSON parsers ────────────────────────────────────────────────

    // SentinelOne EDR alert JSON — needs threatInfo.threatName + agentRealtimeInfo
    const s1Json = parseSentinelOneJson(obj);
    if (s1Json) return s1Json;
      return undefined;
    };
    if (R[75] === 1) { const r = _part75(); if (r !== undefined) return r; }
    const _part76 = (): NormalizedLog | null | undefined => {

    // Qualys VMDR JSON — needs QID + SEVERITY(number) + IP
    const qualysJson = (K.has("IP")&&K.has("QID")&&K.has("SEVERITY")) ? parseQualysJson(obj) : null; /*key*/
    if (qualysJson) return qualysJson;

    // Cisco Talos TI — needs indicator + type=domain|ip|url + threat_type
    const talos = (K.has("indicator")&&K.has("threat_type")&&K.has("type")) ? parseCiscoTalos(obj) : null; /*key*/
    if (talos) return talos;

    // OpenCTI STIX — needs type=indicator|malware + name + created + x_opencti_score
    const opencti = (K.has("created")&&K.has("name")&&K.has("type")) ? parseOpenCTI(obj) : null; /*key*/
    if (opencti) return opencti;

    // PhishTank / URLhaus — needs url + submission_time + phish_detail_url|verified
    const phishtank = (K.has("submission_time")&&(K.has("phish_detail_url")||K.has("urlhaus_reference")||K.has("verified"))&&K.has("url")) ? parsePhishTank(obj) : null; /*key*/
    if (phishtank) return phishtank;

    // Recorded Future TI — needs entity.type + risk.score + entity.name
    const recordedFuture = (K.has("risk")&&K.has("entity")) ? parseRecordedFuture(obj) : null; /*key*/
    if (recordedFuture) return recordedFuture;

    // ── Batch 17 JSON parsers ────────────────────────────────────────────────

    // Cisco Meraki MX dashboard event — needs occurredAt + network.name + type=security_event
    const merakiJson = ((K.has("occurredAt")||K.has("sentAt"))&&(K.has("network")||K.has("networkId")||K.has("networkName"))&&(K.has("alertType")||K.has("alertTypeId")||K.has("type"))) ? parseCiscoMerakiJson(obj) : null; /*key*/
    if (merakiJson) return merakiJson;

    // Azure AD / Entra ID signin — needs userPrincipalName + ipAddress + createdDateTime
    const azureADJson = (K.has("createdDateTime")&&K.has("ipAddress")&&K.has("userPrincipalName")) ? parseAzureADJson(obj) : null; /*key*/
    if (azureADJson) return azureADJson;

    // Zscaler ZIA — needs url + action=Allowed|Blocked + time (distinct from ZPA)
    const ziaJson = (K.has("time")&&K.has("url")&&(K.has("clientip")||K.has("deviceName")||K.has("user"))) ? parseZscalerZIA(obj) : null; /*key*/
    if (ziaJson) return ziaJson;

    // Email threat (combined format) — needs threatId + attackType + messages[]
    const emailThreat = (K.has("threatId")&&K.has("attackType")&&K.has("messages")) ? parseEmailThreat(obj) : null; /*key*/
    if (emailThreat) return emailThreat;

    // Stamus Networks (extended) — needs event_type=alert + alert.signature + alert.severity(number)
    const stamusNetworks = (K.has("alert")&&K.has("src_ip")&&K.has("event_type")) ? parseStamusNetworks(obj) : null; /*key*/
    if (stamusNetworks) return stamusNetworks;

    // ── Batch 16 JSON parsers ────────────────────────────────────────────────

    // AWS GuardDuty JSON — needs type=Category:Service/Sub + severity(number) + accountId
    const guardDutyJson = (K.has("accountId")&&K.has("type")&&K.has("severity")) ? parseGuardDutyJson(obj) : null; /*key*/
    if (guardDutyJson) return guardDutyJson;
      return undefined;
    };
    if (R[76] === 1) { const r = _part76(); if (r !== undefined) return r; }
    const _part77 = (): NormalizedLog | null | undefined => {

    // AWS Config compliance JSON — needs configRuleName + complianceType
    // EventBridge delivers a compliance change wrapped, with the verdict under
    // detail.newEvaluationResult — unwrapped here into the shape the reader takes.
    const awsConfigJson = parseAWSConfigJson(obj?.source === "aws.config" && obj.detail?.configRuleName && obj.detail?.newEvaluationResult?.complianceType
      ? { configRuleName: obj.detail.configRuleName, complianceType: obj.detail.newEvaluationResult.complianceType,
          configurationItem: { resourceType: obj.detail.resourceType, resourceId: obj.detail.resourceId, awsRegion: obj.detail.awsRegion,
            configurationItemCaptureTime: obj.detail.newEvaluationResult.resultRecordedTime ?? obj.time } }
      : obj);
    if (awsConfigJson) return awsConfigJson;

    // GCP Cloud Audit Log JSON — needs protoPayload.methodName + logName=cloudaudit
    const gcpAuditJson = (K.has("logName")&&K.has("protoPayload")) ? parseGCPAuditJson(obj) : null; /*key*/
    if (gcpAuditJson) return gcpAuditJson;

    // Cloudflare Logpush JSON — needs RayID + Action + ClientIP
    // The pre-filter must admit the Access dataset too, or the branch added to
    // parseCloudflareLogpush for it is dead code — the same guard/pre-filter
    // disagreement that hid Meraki and Radware two releases ago.
    // `ray_id` shares its first three characters with `rayid`, so the existing
    // hash already admits the Access dataset; `app_domain` is added for Access
    // records that carry no ray id. Keeping the pre-filter in step with the
    // parser is the same discipline that Meraki and Radware needed.
    const cfLogpush = (NG.has(7496057)||NG.has(6515817)||NG.has(6385776)) ? parseCloudflareLogpush(obj) : null; /*lit:rayid,clientrayid,app_domain*/
    if (cfLogpush) return cfLogpush;
      return undefined;
    };
    if (R[77] === 1) { const r = _part77(); if (r !== undefined) return r; }
    const _part78 = (): NormalizedLog | null | undefined => {

    // Bug Bounty (HackerOne/Bugcrowd) — needs type=report + severity.rating + title
    const bugBounty = (K.has("title")&&(K.has("type")||K.has("vulnerability_information"))&&K.has("severity")) ? parseBugBounty(obj) : null; /*key*/
    if (bugBounty) return bugBounty;

    // Semgrep SAST — needs check_id + path + extra.severity
    const semgrep = (K.has("extra")&&K.has("path")&&K.has("check_id")) ? parseSemgrep(obj) : null; /*key*/
    if (semgrep) return semgrep;

    // Container Scan (Anchore/Grype) — needs vulnerability.id=CVE-* + artifact.name
    const containerScan = (K.has("artifact")&&K.has("vulnerability")) ? parseContainerScan(obj) : null; /*key*/
    if (containerScan) return containerScan;

    // IaC Scan (KICS/Checkov) — needs check_id=CKV_* + check_result + file_path
    const iacScan = (K.has("file_path")&&K.has("check_result")&&K.has("check_id")) ? parseIaCScan(obj) : null; /*key*/
    if (iacScan) return iacScan;

    // ── Batch 15 JSON parsers ────────────────────────────────────────────────

    // Trend Micro Vision One / XDR — needs alertProvider + severity + model
    const tmXDR = (K.has("alertProvider")&&K.has("model")&&K.has("severity")) ? parseTrendMicroXDR(obj) : null; /*key*/
    if (tmXDR) return tmXDR;

    // Microsoft Defender XDR — needs alertType + serviceSource + title
    const msDefXDR = (K.has("serviceSource")&&K.has("alertType")&&K.has("title")) ? parseMSDefenderXDR(obj) : null; /*key*/
    if (msDefXDR) return msDefXDR;

    // Deep Instinct — needs threat_severity + file_name + device_name + STATIC_ANALYSIS|BEHAVIORAL
    const deepInstinct = (K.has("threat_severity")&&K.has("file_name")&&K.has("device_name")) ? parseDeepInstinct(obj) : null; /*key*/
    if (deepInstinct) return deepInstinct;

    // IBM QRadar offense — needs offense_type(number) + severity(number) + description
    const qradarJson = (K.has("offense_type")&&K.has("description")&&K.has("severity")) ? parseQRadarJson(obj) : null; /*key*/
    if (qradarJson) return qradarJson;

    // Nessus / Tenable.sc — needs plugin_id + severity(number) + plugin_name + host.ip
    const nessus = (K.has("plugin_name")&&K.has("plugin_id")&&K.has("host")) ? parseNessusScan(obj) : null; /*key*/
    if (nessus) return nessus;

    // WithSecure / F-Secure Elements — needs engine=epProtection|epDetection + severity + device
    const withSecure = (K.has("engine")&&K.has("device")&&K.has("severity")) ? parseWithSecure(obj) : null; /*key*/
    if (withSecure) return withSecure;

    // ── Batch 14 JSON parsers ────────────────────────────────────────────────

    // Sophos XG JSON — needs type=Event::Firewall|ATP|IPS + date
    const sophosXGJson = (K.has("date")&&K.has("type")) ? parseSophosXGJson(obj) : null; /*key*/
    if (sophosXGJson) return sophosXGJson;

    // ExtraHop Reveal(x) JSON — needs risk_score + participants[] + categories[]
    const extraHopJson = (K.has("participants")&&K.has("categories")&&K.has("risk_score")) ? parseExtraHopJson(obj) : null; /*key*/
    if (extraHopJson) return extraHopJson;

    // Vectra AI JSON — needs threat(number) + certainty(number) + src_ip|account_name
    const vectraJson = (K.has("certainty")&&K.has("threat")&&(K.has("account_name")||K.has("host_name")||K.has("src_ip"))) ? parseVectraJson(obj) : null; /*key*/
    if (vectraJson) return vectraJson;

    // ThreatLocker — needs type=*Blocked|Allowed + computer + application
    const threatlocker = (K.has("computer")&&K.has("application")&&K.has("type")) ? parseThreatLocker(obj) : null; /*key*/
    if (threatlocker) return threatlocker;

    // CyberArk PAS — needs Type=CyberArk or PAMActionID + Username
    const cyberarkJson = ((K.has("User")||K.has("Username"))&&(K.has("PAMActionID")||K.has("Type"))) && (NG.has(6519138)||NG.has(7364973)) ? parseCyberArkJson(obj) : null; /*key*/ /*lit:cyberark,pamactionid*/
    if (cyberarkJson) return cyberarkJson;

    // Deception (Attivo/Smokescreen) — needs attacker_ip + alert_type + severity
    const deception = (K.has("attacker_ip")&&K.has("alert_type")&&(K.has("confidence")||K.has("severity"))) ? parseDeception(obj) : null; /*key*/
    if (deception) return deception;

    // Sumo Logic CSE — needs signalId + ruleId + severity(number)
    const sumoCSE = (K.has("signalId")&&K.has("ruleId")&&K.has("severity")) ? parseSumoCSE(obj) : null; /*key*/
    if (sumoCSE) return sumoCSE;

    // ── Batch 13 JSON parsers ────────────────────────────────────────────────

    // AWS CloudWatch Logs JSON — needs @logGroup or logGroup + @message/message
    const cwJson = ((K.has("@logGroup")||K.has("logGroup"))&&(K.has("@message")||K.has("message"))) ? parseCloudWatchJson(obj) : null; /*key*/
    if (cwJson) return cwJson;

    // GitHub Actions CI audit — needs action=workflow_run.* + repository + created_at
    const ghActions = (K.has("created_at")&&K.has("repository")&&K.has("action")) ? parseGitHubActions(obj) : null; /*key*/
    if (ghActions) return ghActions;

    // ArgoCD GitOps audit — needs project/app + argo in msg + time
    const argocd = ((K.has("message")||K.has("msg"))&&(K.has("app")||K.has("application")||K.has("dest_namespace")||K.has("project"))) ? parseArgoCD(obj) : null; /*key*/
    if (argocd) return argocd;

    // Sysdig Secure (Falco cloud — distinct from parseSysdig) — needs rule + priority + source=syscall|k8s_audit
    const sysdigSecure = (K.has("output")&&K.has("priority")&&K.has("rule")) ? parseSysdigSecure(obj) : null; /*key*/
    if (sysdigSecure) return sysdigSecure;

    // Panther SIEM — needs p_log_type + p_severity + p_rule_id
    const panther = (K.has("p_log_type")&&K.has("p_rule_id")&&K.has("p_severity")) ? parsePantherSIEM(obj) : null; /*key*/
    if (panther) return panther;

    // GELF before Traefik — GELF requires version + host + short_message
    const gelf = (K.has("short_message")&&K.has("version")&&K.has("host")) ? parseGELF(obj) : null; /*key*/
    if (gelf) return gelf;

    const traefik = ((K.has("ClientAddr")||K.has("RequestAddr")||K.has("RequestPath"))&&(K.has("RouterName")||K.has("entryPointName")||K.has("routerName"))) ? parseTraefik(obj) : null; /*key*/
    if (traefik) return traefik;

    // ── Vendor JSON parsers recovered from generic-fallback audit ──────────
    // Auth0 tenant log — needs log_id + client_id + short type code + date
    const auth0Log = (K.has("date")&&K.has("log_id")&&K.has("client_id")) ? parseAuth0Log(obj) : null; /*key*/
    if (auth0Log) return auth0Log;

    // Cloudflare Access audit — needs AppDomain + UserEmail + Allowed
    const cfAccessAudit = (K.has("Allowed")&&K.has("AppDomain")&&K.has("UserEmail")) ? parseCloudflareAccessAudit(obj) : null; /*key*/
    if (cfAccessAudit) return cfAccessAudit;

    // Cloudflare Gateway DNS — needs QueryName + ResolverDecision
    const cfGatewayDns = (K.has("QueryName")&&K.has("ResolverDecision")) ? parseCloudflareGatewayDns(obj) : null; /*key*/
    if (cfGatewayDns) return cfGatewayDns;

    // Cloudflare Gateway HTTP — needs HTTPHost + URL + an Action or policy
    const cfGatewayHttp = (K.has("HTTPHost")&&K.has("URL")&&(K.has("Action")||K.has("PolicyName"))) ? parseCloudflareGatewayHttp(obj) : null; /*key*/
    if (cfGatewayHttp) return cfGatewayHttp;

    // Docker Engine event — needs Type + Action + Actor + timeNano/scope
    const dockerEvent = (K.has("Actor")&&(K.has("scope")||K.has("timeNano"))&&K.has("Action")) ? parseDockerEngineEvent(obj) : null; /*key*/
    if (dockerEvent) return dockerEvent;

    // Barracuda Web Security Gateway — needs product=~Barracuda + src_ip/url
    const barracudaWeb = ((K.has("src_ip")||K.has("url"))) && (NG.has(6447474)) ? parseBarracudaWebGateway(obj) : null; /*key*/ /*lit:barracuda*/
    if (barracudaWeb) return barracudaWeb;
      return undefined;
    };
    if (R[78] === 1) { const r = _part78(); if (r !== undefined) return r; }
    const _part79 = (): NormalizedLog | null | undefined => {

    // Snort 3 alert_json — needs gid + sid + msg + src_addr/src_ap
    const snort3 = (K.has("gid")&&K.has("sid")&&(K.has("src_addr")||K.has("src_ap"))) ? parseSnort3Alert(obj) : null; /*key*/
    if (snort3) return snort3;

    // ModSecurity JSON audit — needs transaction.producer.modsecurity
    const modsecJson = (K.has("transaction")&&(K.has("messages")||K.has("transaction"))) ? parseModSecurityAudit(obj) : null; /*key*/
    if (modsecJson) return modsecJson;

    // Caddy structured access log — needs logger=http.log.* + request.remote_ip
    const caddy = (K.has("logger")&&K.has("request")) ? parseCaddyAccess(obj) : null; /*key*/
    if (caddy) return caddy;

    // FireEye/Trellix HX — needs appliance + alert object or msg=alert.*
    const fireeyeHx = (K.has("appliance")) && (NG.has(6385776)) ? parseFireEyeHX(obj) : null; /*key*/ /*lit:appliance*/
    if (fireeyeHx) return fireeyeHx;
      return undefined;
    };
    if (R[79] === 1) { const r = _part79(); if (r !== undefined) return r; }

    // Generic JSON fallback — no vendor parser claimed this record.
    //
    // The reader itself lives in server/parsers/jsonGenericFallback.ts and is
    // called from all three doors into it, because when the fast path near the
    // top of this function and the catch below called a COPY of it, the copy
    // drifted: an ECS record stating `log.level: "error"` reached storage as
    // `info` if it came through the fast path, and lost its user and peer
    // address entirely. A record's fields must not depend on which door it
    // came through.
    return _buildGenericJsonResult(obj, line);
  } catch {
    // A vendor parser threw. The ENTIRE ~3,000-parser chain — every parser after
    // the one that threw, and the generic fallback directly above — lives inside
    // this single try, so one bad field used to discard the whole record: it left
    // parseJSON as null and landed on the raw fallback as
    // `source=unknown level=info category=raw`, with the JSON blob as the message.
    //
    // Measured, not theoretical: a type-fuzz over the JSON corpus (40,325 probes,
    // one leaf field at a time) found 118 such sites across 105 parsers. A Sophos
    // Central ransomware CLEANUP whose `severity` arrived as the number 3 instead
    // of the string "3" lost its vendor, its level, its host and every field — a
    // difference between exporters, not an exotic input. The blast radius is not
    // even the throwing parser: a throw early in the chain discards records that
    // a LATER parser would have handled correctly.
    //
    // Salvage what the generic reader can still see. A record with its source,
    // level, message, addresses and user is enormously better than `raw`, and
    // this cannot mask a regression: the fuzz gate asserts no corpus line reaches
    // this path at all.
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      try { return _buildGenericJsonResult(obj, line); } catch { /* fall through */ }
    }
    return null;
  }
}
