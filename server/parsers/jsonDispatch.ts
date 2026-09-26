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
import {
  NormalizedLog, _ng3Json, _restorePrimitiveCoercion, _str, normalizeLevel, safeIp, safePort, safeProto, safeUser,
} from "./common";
import {
  jsonFallbackFields,
} from "./jsonFallbackFields";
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
  parseAgariExtJson, parseAkamaiJson, parseAnomaliExtJson, parseAnsibleTowerExtJson, parseAppViewXJsonB144, parseArubaClearPassExtJson,
  parseAuthentic8Json, parseAwarenessTechJson, parseAwsCdkJson, parseAzureCdnJson, parseBarracudaEmailExtJson, parseBeyondTrustPsmJson,
  parseBigIdJson, parseBitSightJson, parseBradfordNacJson, parseBroadcomDlpJson, parseCalypsoAiJson, parseCarbonBlackExtJson, parseCatoJsonB143,
  parseCentrifyJson, parseCertManagerJsonB144, parseCheckovB166Json, parseCiscoEmailExtJson, parseCiscoIseExtJson, parseCloudFrontJsonB161,
  parseContrastSecJson, parseCorelight2Json, parseCrossplaneB189Json, parseCybehavenJson, parseCyberArkPsmJson, parseCybereasonExtJson,
  parseCyborgSecurityJson, parseCywareB173Json, parseD3SecurityB171Json, parseDataDomeJsonB141, parseDatadogAsmJson, parseDigiCertJsonB144,
  parseDigitalGuardianJsonB142, parseDtexJson, parseEclecticIqJson, parseEricomJson, parseExtraHopExtJson, parseFalcosidekickJson,
  parseFastlyWafJson, parseForcepointDlpJson, parseForescoutExtJson, parseFortisdwanJson, parseGarrisonJson, parseGigamonJson, parseHiddenLayerJson,
  parseHumanSecurityJson, parseImpervaCdnJson, parseIngenicoJson, parseJscramblerJson, parseKicsJson, parseKountJson, parseKubeArmorExtJson,
  parseMandiantAdvJson, parseMcAfeeDlpExtJson, parseMenloJson, parseMimecastExtJson, parseMitreNavJson, parseModelScanJson, parseMorphisecExtJson,
  parseNcrJson, parseNetflowB169Json, parseNetskopesDlpJson, parseNightfallJsonB142, parseObserveItJson, parsePanoraysJson, parsePerimeterXJson,
  parsePrismaSdwanJson, parseProofpointTapExtJson, parseProtectAiJson, parsePulsePolicyJson, parsePulumiJson, parseReaQtaExtJson,
  parseRecordedFutureExtJson, parseRfHuntJson, parseRiskReconB192Json, parseRiskifiedJson, parseRobustIntelJson, parseScrutinizerJson,
  parseSectigoJsonB144, parseSecurityScorecardB192Json, parseShuffleJson, parseSignalSciJson, parseSnykIacJson, parseSqreenJson, parseSquareJson,
  parseSshBastionJson, parseSwimlaneSyslogJson, parseSymantecDlpExtJson, parseSymantecRbiJson, parseSysdigSecureB167Json, parseTaniumExtJson,
  parseTeramindJson, parseTerraformCloudJson, parseTerrascanB166Json, parseTetragonB167Json, parseTfsecB166Json, parseThreatQExtJson,
  parseTinesExtJson, parseToastPosJson, parseTorqExtJson, parseTqHuntJson, parseTraceeB167Json, parseUpGuardJson, parseVeloCloudJson,
  parseVenafiJsonB144, parseVeriatoJson, parseVerifoneJson, parseViptelaJson, parseWallixSessionJson, parseZscalerDlpJson,
} from "./pack08-stellar-cyber-hunters-ai-code42-incydr-threa";
import {
  parseA10NetworksJson, parseAbbJson, parseAcronisB197Json, parseActimizeJsonB149, parseActiveMqJson, parseAppDynamicsJson, parseAppMeshJson,
  parseAquaWaveB196Json, parseAquaWaveJson, parseArgusCyberJson, parseAttackerKbJson, parseAutocryptJson, parseAviNetworksJson, parseAwsIotJson,
  parseAwsSecLakeJson, parseAzureDevOpsJson, parseAzureFuncJson, parseAzureIotJson, parseAzureSentinelExtJson, parseBeyondCorpJson,
  parseBigIdExtJson, parseBigQueryExtJson, parseBioCatchJson, parseBitbucketJsonB157, parseBitdefenderExtB195Json, parseBlueCatJson,
  parseBoschVideoJson, parseBottomlineJson, parseC2ASecurityJson, parseCaAcf2Json, parseCernerJson, parseCfAccessJson, parseCfGamingJson,
  parseCfWorkersJson, parseCiscoIosXrJson, parseCitrixAdcJson, parseCofenseB155Json, parseCohesityExtJson, parseConsulConnectJsonB159,
  parseDatabricksExtJson, parseDatadogApmJson, parseDeepInstinctExtB195Json, parseDellPowerStoreJson, parseDeltaControlsJson, parseDepTrackJson,
  parseDruvaJson, parseDynatraceExtJson, parseEfficientIpJson, parseElasticApmJson, parseElasticSecExtJson, parseEmersonDeltaVJson,
  parseEntrustPqcJson, parseEnvoyJson, parseEpicEhrJson, parseEpssJson, parseEricssonOssJson, parseExterroJson, parseF5BigIpExtJson,
  parseFastlyComputeJson, parseFeaturespaceJsonB149, parseFossaJson, parseGameLiftJson, parseGameShieldJson, parseGcpChronicleJson, parseGcpFuncJson,
  parseGeGridJson, parseGeProficyJson, parseGenetecJson, parseGerritJson, parseGithubAdvSecJson, parseGitlabSastJson, parseGoogleSecOpsJson,
  parseGridinSoftJson, parseGuardKnoxJson, parseGuardiumExtJson, parseHoneywellBmsJson, parseHoneywellEnergyJson, parseHoneywellExperionJson,
  parseHpeNimbleJson, parseHuaweiU2000Json, parseIbmQuantumSafeJson, parseIbmSpectrumJson, parseIllumioJson, parseImpervaDamJson, parseImprivataJson,
  parseInTotoJsonB156, parseInfobloxExtJson, parseInfosecIqJson, parseInmarsatJson, parseIridiumJson, parseIstioJsonB159, parseJohnsonCtrlJson,
  parseJunosExtJson, parseKafkaJson, parseKmsPqcJson, parseKnowBe4JsonB155, parseKubeBenchB194Json, parseKubeHunterB194Json, parseKyvernoB194Json,
  parseLaceworkB196Json, parseLaceworkExtJson, parseLambdaJson, parseLenelJson, parseLinkerdJsonB159, parseMalwarebytesExtB195Json,
  parseMcAfeeDamB181Json, parseMeditechJson, parseMenAndMiceJson, parseMilestoneXprotectJson, parseMimecastAwareJson, parseMinervaLabsJson,
  parseNatsJson, parseNetAppOntapExtJson, parseNetskopeB148Json, parseNewRelicExtJson, parseNiceActimizeJson, parseNokiaNetActJson, parseNuanceJson,
  parseNuixJson, parseNvdFeedJson, parseOneTrustExtJson, parseOpaGatekeeperJson, parseOracleAuditVaultJson, parseOrcaB196Json, parseOrcaExtJson,
  parseOsiSoftPiJson, parsePalantirJson, parsePaloPqcJson, parsePolarisJson, parsePrismaComputeJson, parsePrismaExtJson, parsePrivitarJson,
  parseProofpointSaJson, parsePulsarJson, parsePureStorageJson, parseRabbitMqJson, parseRacfExtJson, parseRadwareJson, parseRedshiftExtJson,
  parseRelativityJson, parseRubrikExtJson, parseSchneiderBmsJson, parseSchneiderElecJson, parseSecuritiAiJson, parseSiemensDesigoJson,
  parseSiemensEnergyJson, parseSigstoreJson, parseSlsaJson, parseSnowflakeExtJson, parseSoftwareHouseJson, parseStarlinkJson, parseSteamGuardJson,
  parseSysdigB196Json, parseThalesPqcJson, parseTopSecretJson, parseTrustArcJson, parseTrustwaveDbJson, parseUmbrellaExtJson, parseUpstreamJson,
  parseVanguardJson, parseVeeamExtJson, parseVeritasEdiscJson, parseVulnDbJson, parseVulnersJson, parseWizExtJson, parseYokogawaJson,
  parseZSecureJson, parseZlTechJson, parseZosJson, parseZscalerZpaJson,
} from "./pack09-batch-194-json-parsers-kube-bench-kube-hunte";
import {
  parseATTUSMJson, parseAWSCognitoJson, parseAWSEKSJson, parseAWSElastiCacheJson, parseAWSGlueJson, parseAWSKinesisJson, parseAWSLambdaJson,
  parseAWSRDSJson, parseAWSRedshiftJson, parseAWSSNSJson, parseAWSSQSJson, parseAbnormalSecurityJson, parseActimizeJson, parseAgariEmailJson,
  parseAlertLogicJson, parseAmbassadorJson, parseAnchoreJsonB146, parseApigeeJson, parseAquaSecurityJsonB146, parseArcherGRCJson, parseArconJson,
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
  parseAWSSecurityHub, parseAqua, parseArgoCD, parseAuth0TenantLog, parseAzureDevOps, parseAzureFirewall, parseAzureSentinel, parseBitdefender,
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
  _GENERIC_JSON_KEYS, _buildGenericJsonResult, _houseCategory, parseAbnormalSecurity, parseAppDynamics, parseArea1, parseAtlassian, parseAuth0Log,
  parseBarracudaWebGateway, parseCaddyAccess, parseCatoJson, parseChronicle, parseCiscoSecureX, parseCiscoWebexJson, parseCloudflareAccessAudit,
  parseCloudflareGatewayDns, parseCloudflareGatewayHttp, parseCribl, parseDatadog, parseDockerEngineEvent, parseDropbox, parseElasticECS,
  parseElasticSecurity, parseFireEyeHX, parseForescoutJson, parseGlobalProtectJson, parseGoogleDrive, parseHumio, parseJuniperMistJson, parseMSTeams,
  parseMimecastJson, parseModSecurityAudit, parseNetflowJson, parseNewRelic, parseNutanixJson, parseObsidian, parseOktaV2, parsePagerDuty,
  parsePingOneJson, parseProofpointTAP, parseRubrik, parseServiceNow, parseSnort3Alert, parseSplunkHEC, parseSwimlaneSoar, parseTenableCloud,
  parseThousandEyes, parseTines, parseWorkday,
} from "./pack18-pingone";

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

    // Try specialized JSON parsers first
    // ORDER MATTERS: more-specific parsers must come before less-specific ones
    // to avoid false-positive matches on shared field names.

    const cloudtrail = (NG.has(6649445)) ? parseCloudTrail(obj) : null; /*lit:eventname*/
    if (cloudtrail) return cloudtrail;

    // AI control plane runs AHEAD of the generic cloud-audit parsers on purpose:
    // parseAzureLog and parseGCPAuditLog both claim their vendor's AI records on
    // the strength of a resourceId / protoPayload and reduce them to the bare
    // operation name, dropping the model, the principal and the token counts.
    const aiCp = parseAIControlPlaneJson(obj);
    if (aiCp) return aiCp;
    const mcp = parseMCPJson(obj);
    if (mcp) return mcp;

    // Intune diagnostic exports carry an Azure-style resourceId, so the
    // generic Azure parser claimed them and dropped user/device/compliance.
    const intuneJ = parseIntuneJson(obj);
    if (intuneJ) return intuneJ;

    const azure = parseAzureLog(obj);
    if (azure) return azure;

    const gcp = (NG.has(7369327)||NG.has(7106407)) ? parseGCPAuditLog(obj) : null; /*lit:protopayload,logname*/
    if (gcp) return gcp;

    const cloudflare = (NG.has(6515817)||NG.has(6382452)) ? parseCloudflare(obj) : null; /*lit:clientip,action*/
    if (cloudflare) return cloudflare;

    const edr = parseEDRJson(obj);
    if (edr) return edr;

    const sentinelone = (NG.has(6383461)||NG.has(7628914)) ? parseSentinelOne(obj) : null; /*lit:agentdetectedat,threatinfo,agentcomputername*/
    if (sentinelone) return sentinelone;

    const carbonblack = parseCarbonBlack(obj);
    if (carbonblack) return carbonblack;

    const okta = parseOkta(obj);
    if (okta) return okta;

    const duo = parseDuo(obj);
    if (duo) return duo;

    // GELF: very distinctive signature (version="1.1" + short_message + host),
    // no risk of collision. Hoisted from late dispatch to save ~170us per call
    // on Graylog-shaped events.
    if (obj.version === "1.1" && typeof obj.short_message === "string" && typeof obj.host === "string") {
      const gelfEarly = parseGELF(obj);
      if (gelfEarly) return gelfEarly;
    }

    // Elasticsearch before Zscaler: Elasticsearch has an 'event' object; Zscaler needs ClientIP
    const esAudit = parseElasticsearchAudit(obj);
    if (esAudit) return esAudit;

    const zscaler = parseZscaler(obj);
    if (zscaler) return zscaler;

    // Mimecast before MessageTrace: Mimecast uses lowercase camelCase sender/recipient + route field
    const mimecast = parseMimecast(obj);
    if (mimecast) return mimecast;

    const msgTrace = parseMessageTrace(obj);
    if (msgTrace) return msgTrace;

    const o365 = (NG.has(7827314)||NG.has(7303269)||NG.has(7697253)) ? parseOffice365(obj) : null; /*lit:workload,operation,userid*/
    if (o365) return o365;

    const proofpoint = (NG.has(7565409)||NG.has(7366761)||NG.has(7628914)) ? parseProofpoint(obj) : null; /*lit:spamscore,phishscore,threatsinfomap*/
    if (proofpoint) return proofpoint;

    const mongodb = parseMongoDB(obj);
    if (mongodb) return mongodb;

    // Microsoft Entra ID Identity Protection (riskyUsers / riskDetections)
    // MUST come before the plain sign-in parser. The dedicated parser
    // self-skips when the input looks like a regular sign-in (it has
    // appDisplayName + status etc.); without this early dispatch, every
    // riskyUsers / riskDetections shape was being picked up later as a
    // false-positive by SentinelOne Ranger or stayed unmatched.
    const azureRisk = parseAzureADRiskEventJson(obj);
    if (azureRisk) return azureRisk;

    const azureAD = parseAzureADSignIn(obj);
    if (azureAD) return azureAD;

    const guardduty = (NG.has(7633264)||NG.has(7562614)||NG.has(7562610)) ? parseGuardDuty(obj) : null; /*lit:type,severity,service*/
    if (guardduty) return guardduty;

    const awsWaf = parseAWSWAF(obj);
    if (awsWaf) return awsWaf;

    const gworkspace = parseGoogleWorkspace(obj);
    if (gworkspace) return gworkspace;

    const unifi = parseUniFi(obj);
    if (unifi) return unifi;

    const imperva = (NG.has(7565923)||NG.has(6384741)||NG.has(6382452)) ? parseImperva(obj) : null; /*lit:src,alert,act*/
    if (imperva) return imperva;

    const akamai = parseAkamai(obj);
    if (akamai) return akamai;


    const trendmicro = parseTrendMicro(obj);
    if (trendmicro) return trendmicro;

    const eset = parseESET(obj);
    if (eset) return eset;

    const sophosCentral = (NG.has(7562614)||NG.has(6647396)) ? parseSophosCentral(obj) : null; /*lit:severity,endpoint_id*/
    if (sophosCentral) return sophosCentral;

    // OneLogin must be after Suricata's stricter checks — Suricata now requires src_ip/dest_ip/alert/proto
    const onelogin = (NG.has(6649445)||NG.has(6382452)) ? parseOneLogin(obj) : null; /*lit:event_type_id,actor_user_name*/
    if (onelogin) return onelogin;

    // Suricata comes after OneLogin — needs event_type + network context (src_ip/dest_ip)
    const suricata = (NG.has(6649445)) ? parseSuricataEVE(obj) : null; /*lit:event_type*/
    if (suricata) return suricata;

    const mcafeeJson = parseMcAfeeJSON(obj);
    if (mcafeeJson) return mcafeeJson;

    const container = parseContainerLog(obj);
    if (container) return container;

    const vault = parseVaultAudit(obj);
    if (vault) return vault;

    // Cisco Umbrella before generic — needs action + domain + identities
    const umbrella = parseCiscoUmbrella(obj);
    if (umbrella) return umbrella;

    // Cisco AMP — needs event_type + computer.hostname + computer.ip_addresses
    const amp = parseCiscoAMP(obj);
    if (amp) return amp;

    // Cortex XDR — needs endpoint_id + event_type + actor_process_image_name
    const cortex = parseCortexXDR(obj);
    if (cortex) return cortex;

    // Cylance — needs DeviceName + (SHA256 or FilePath)
    const cylance = parseCylance(obj);
    if (cylance) return cylance;

    // Cybereason — needs malopId + suspicion
    const cybereason = parseCybereason(obj);
    if (cybereason) return cybereason;

    // Malwarebytes — needs computerName + threatName/actionType
    const malwarebytes = parseMalwarebytes(obj);
    if (malwarebytes) return malwarebytes;

    // Tenable / Nessus — needs pluginID + ip
    const tenable = (NG.has(7367797)) ? parseTenable(obj) : null; /*lit:pluginid*/
    if (tenable) return tenable;

    // Qualys VMDR — needs QID + Title + IP
    const qualys = parseQualys(obj);
    if (qualys) return qualys;

    // Rapid7 InsightVM — needs vulnerabilityId + ipAddress
    const rapid7 = parseRapid7(obj);
    if (rapid7) return rapid7;

    // ExtraHop — needs risk_score + categories + title
    const extrahop = parseExtraHop(obj);
    if (extrahop) return extrahop;

    // Akamai ETP JSON — the product had a syslog parser only, so its Security
    // Events API output was unparsed and then mis-claimed by three unrelated
    // parsers in turn as each generic gate ahead of it was tightened.
    const etpJson = parseAkamaiEtpJson(obj);
    if (etpJson) return etpJson;

    // HashiCorp hclog JSON (@level/@message/@timestamp) — Consul, Nomad, Vault
    // and Boundary all emit it, and every one of those parsers reads the TEXT
    // form only, so the family reached the generic handler unparsed.
    const hclog = parseHashiCorpHclogJson(obj);
    if (hclog) return hclog;

    // Darktrace — needs pbid + score + device
    const darktrace = parseDarktrace(obj);
    if (darktrace) return darktrace;

    // Rapid7 InsightIDR alert — needs a title plus an rrn or alert_type+priority
    const insightIdr = parseInsightIDRAlert(obj);
    if (insightIdr) return insightIdr;

    // Snyk WEBHOOK payload — `{project, newIssues:[{issueData:{…}}]}`, which is
    // what a SIEM actually receives. parseSnyk below handles the flat API issue
    // object (`{id, severity, packageName}`); the two shapes are disjoint.
    const snykIssue = parseSnykIssue(obj);
    if (snykIssue) return snykIssue;

    // 1Password Events API — needs target_user + category, its own pairing
    const onePassword = parseOnePasswordEvent(obj);
    if (onePassword) return onePassword;

    // LastPass Enterprise report — PascalCase-with-underscore column names
    const lastPass = parseLastPassReport(obj);
    if (lastPass) return lastPass;

    // Auth0 tenant log — needs a known `type` code + date + a client/connection
    const auth0 = parseAuth0TenantLog(obj);
    if (auth0) return auth0;

    // Netskope CASB — needs app + risk_level_id + type
    const netskope = parseNetskope(obj);
    if (netskope) return netskope;

    // GitLab Audit — needs author_name + entity_type + action
    const gitlab = parseGitLabAudit(obj);
    if (gitlab) return gitlab;

    // PingOne audit — needs recordedAt + action.type + actors
    const pingone = parsePingOneAudit(obj);
    if (pingone) return pingone;

    // PingFederate — needs @product + @version + tracking.id
    const pingfed = parsePingFederate(obj);
    if (pingfed) return pingfed;

    // JumpCloud — needs id + organization + event_type
    const jumpcloud = parseJumpCloud(obj);
    if (jumpcloud) return jumpcloud;

    // Azure Firewall — needs category + operationName + properties.destinationIp
    const azfw = parseAzureFirewall(obj);
    if (azfw) return azfw;

    // Prisma Cloud — needs id + policy.policyType + alert.status
    const prisma = (NG.has(6384741)||NG.has(7497075)) ? parsePrismaCloud(obj) : null; /*lit:alertruleid,resourcetype*/
    if (prisma) return prisma;

    // Dragos OT — needs id + artifact.type + activity.type
    const dragos = parseDragos(obj);
    if (dragos) return dragos;

    // Claroty OT — needs id + protocol + site_id
    const claroty = parseClaroty(obj);
    if (claroty) return claroty;

    // Nozomi Networks — needs id + risk_score + network_name
    const nozomi = parseNozomi(obj);
    if (nozomi) return nozomi;

    // GitHub Enterprise Audit Log — needs action + actor + (repo or org)
    const ghEnterprise = parseGitHubAudit(obj);
    if (ghEnterprise) return ghEnterprise;

    // Azure DevOps — needs actorDisplayName + category + operationType
    const azDevOps = parseAzureDevOps(obj);
    if (azDevOps) return azDevOps;

    // Microsoft Intune MDM — needs auditEventType + activityResult
    const intune = parseMicrosoftIntune(obj);
    if (intune) return intune;

    // Jamf Pro — needs component + action + (computer or device)
    const jamf = parseJamf(obj);
    if (jamf) return jamf;

    // Kong Gateway — needs request.url + response.status + service.name
    const kong = parseKongGateway(obj);
    if (kong) return kong;

    // AWS Security Hub — needs SchemaVersion=2018-10-08 + Title
    const awsSecHub = parseAWSSecurityHub(obj);
    if (awsSecHub) return awsSecHub;

    // GCP Security Command Center — needs category + state + name with "findings"
    const gcpScc = parseGCPSCC(obj);
    if (gcpScc) return gcpScc;

    // Bitdefender GravityZone — needs computer_name + module (AV/EDR)
    const bitdefender = parseBitdefender(obj);
    if (bitdefender) return bitdefender;

    // Vectra AI NDR — needs threat + certainty + (src_ip or host_ip)
    const vectra = parseVectra(obj);
    if (vectra) return vectra;

    // Lacework CSPM — needs ALERT_ID + ALERT_TYPE + SEVERITY
    const lacework = parseLacework(obj);
    if (lacework) return lacework;

    // Aqua Security — needs vulnerability_id+severity+image OR type=alert+container_id
    const aqua = parseAqua(obj);
    if (aqua) return aqua;

    // Snyk — needs id starting with SNYK- + severity + packageName
    const snyk = parseSnyk(obj);
    if (snyk) return snyk;

    // Tanium — needs computer_name + event_type + (intel_type or finding_type)
    const tanium = parseTanium(obj);
    if (tanium) return tanium;

    // Illumio microsegmentation — needs pce_fqdn + event_type
    const illumio = parseIllumio(obj);
    if (illumio) return illumio;

    // SailPoint IdentityNow — needs action + created + target.name or actor.name
    const sailpoint = parseSailPoint(obj);
    if (sailpoint) return sailpoint;

    // Corelight NDR — needs _path + uid + _system_name (Zeek-derived)
    const corelight = parseCorelight(obj);
    if (corelight) return corelight;

    // Secureworks Taegis XDR — needs alert_type + sensor_types[]
    const secureworks = parseSecureworks(obj);
    if (secureworks) return secureworks;

    // Exabeam UEBA — needs eventType + riskScore + (sessionId or user)
    const exabeam = parseExabeam(obj);
    if (exabeam) return exabeam;

    // Stamus Networks IDS — needs alert.signature + event_type=alert + src_ip
    const stamus = parseStamus(obj);
    if (stamus) return stamus;

    // Falco JSON — needs rule + priority + output + (output_fields or time)
    const falcoJson = parseFalcoJson(obj);
    if (falcoJson) return falcoJson;

    // Sysdig Secure — needs policyName + severity + (containerId or hostName)
    const sysdig = parseSysdig(obj);
    if (sysdig) return sysdig;

    // Twistlock / Prisma Cloud Compute — needs category + attackTechniques[]
    const twistlock = parseTwistlock(obj);
    if (twistlock) return twistlock;

    // OPA / Gatekeeper policy — needs decision_id+input+result OR violatingResource+constraint
    const opa = parseOPAGatekeeper(obj);
    if (opa) return opa;

    // Salesforce Event Monitoring — needs EVENT_TYPE + USER_ID + CLIENT_IP
    const salesforce = parseSalesforce(obj);
    if (salesforce) return salesforce;

    // IBM QRadar offense — needs offense_id + description + severity
    const qradar = parseQRadar(obj);
    if (qradar) return qradar;

    // Securonix UEBA — needs policyname + riskscore + resourceusername
    const securonix = parseSecuronix(obj);
    if (securonix) return securonix;

    // Snowflake security logs — needs USER_NAME + EVENT_TYPE + IS_SUCCESS
    const snowflake = parseSnowflake(obj);
    if (snowflake) return snowflake;

    // MISP threat intel — needs Event.id + Event.info + Event.threat_level_id
    const misp = parseMISP(obj);
    if (misp) return misp;

    // Teleport JSON — needs event + user + (addr.remote or server_id or namespace)
    const teleportJson = parseTeleportJson(obj);
    if (teleportJson) return teleportJson;

    // Osquery JSON diff — needs name + action=added|removed + hostIdentifier
    const osqueryJson = parseOsqueryJson(obj);
    if (osqueryJson) return osqueryJson;

    // Carbon Black Cloud — needs device_name + type + (threat_id or alert_id)
    const cbCloud = parseCarbonBlackCloud(obj);
    if (cbCloud) return cbCloud;

    // Rapid7 InsightIDR alerts — needs title + priority + investigation
    const insightIDR = parseInsightIDR(obj);
    if (insightIDR) return insightIDR;

    // StrongDM — needs datasource_name + actor.email
    const strongdm = parseStrongDM(obj);
    if (strongdm) return strongdm;

    // Terraform Cloud audit — needs type=audit_trail_event + attributes.actor
    const terraform = (NG.has(6387044)||NG.has(6386804)) ? parseTerraformCloud(obj) : null; /*lit:audit_trail_event,attributes*/
    if (terraform) return terraform;

    // Sumo Logic alert — needs AlertName + ResultCount + AlertCondition
    const sumo = parseSumoLogic(obj);
    if (sumo) return sumo;

    // Huntress MDR — needs headline + account_name + severity
    const huntress = parseHuntress(obj);
    if (huntress) return huntress;

    // Wiz CSPM — needs severity + status=OPEN|RESOLVED + resource + (type or control.name)
    const wiz = parseWiz(obj);
    if (wiz) return wiz;

    // Orca Security — needs state.alert_severity + asset + (subject or title)
    const orca = parseOrca(obj);
    if (orca) return orca;

    // Slack Enterprise Audit — needs action + actor.user.email + entity.type
    const slack = parseSlackAudit(obj);
    if (slack) return slack;

    // Box Events — needs type=event + event_type + created_by.login
    const box = parseBoxEvents(obj);
    if (box) return box;

    // Kubernetes Audit Log — needs kind=Event + apiVersion=audit.k8s.io + verb + user
    const k8sAudit = (NG.has(6649445)) ? parseK8sAudit(obj) : null; /*lit:event*/
    if (k8sAudit) return k8sAudit;

    // Microsoft Defender for Identity — needs Category + ExternalId + Severity + Entities
    const mdi = parseDefenderIdentity(obj);
    if (mdi) return mdi;

    // Azure Sentinel incidents — needs properties.severity + properties.title + properties.incidentNumber
    const sentinel = parseAzureSentinel(obj);
    if (sentinel) return sentinel;

    // Zscaler Private Access (ZPA) — needs SessionStatus + User + AppName + ClientPublicIp
    const zpa = parseZscalerZPA(obj);
    if (zpa) return zpa;

    // Cortex XSOAR / Demisto JSON — needs Type=playbook|task|incident + Status
    const xsoarJson = parseXSOARJson(obj);
    if (xsoarJson) return xsoarJson;

    // PingOne JSON — needs type + actors + id + createdAt
    const pingOneJson = parsePingOneJson(obj);
    if (pingOneJson) return pingOneJson;

    // Rubrik CDM — needs objectType + eventType + status + (eventId or objectName)
    const rubrik = parseRubrik(obj);
    if (rubrik) return rubrik;

    // Netflow enriched JSON — needs src_addr + dst_addr + proto + (bytes or packets)
    const netflowJson = parseNetflowJson(obj);
    if (netflowJson) return netflowJson;

    // Cisco ThousandEyes — needs alertName + severity + type + (permalink or testId)
    const thousandEyes = parseThousandEyes(obj);
    if (thousandEyes) return thousandEyes;

    // AppDynamics APM — needs eventType + application + severity + (tier or node)
    const appDynamics = parseAppDynamics(obj);
    if (appDynamics) return appDynamics;

    // New Relic APM/observability — needs appName + eventType + accountId
    const newRelic = parseNewRelic(obj);
    if (newRelic) return newRelic;

    // Datadog security signals — needs attributes.title + attributes.severity + attributes.rule
    const datadog = parseDatadog(obj);
    if (datadog) return datadog;

    // Splunk HEC JSON — needs sourcetype + host + event (object or string)
    const splunkHEC = parseSplunkHEC(obj);
    if (splunkHEC) return splunkHEC;

    // PagerDuty webhook — needs incident.id + incident.urgency + event
    const pagerduty = parsePagerDuty(obj);
    if (pagerduty) return pagerduty;

    // Atlassian Jira/Confluence audit — needs type + affectedObject + author
    const atlassian = parseAtlassian(obj);
    if (atlassian) return atlassian;

    // Workday HCM — needs signon.sysAccount + signon.networkAddress
    const workday = parseWorkday(obj);
    if (workday) return workday;

    // ServiceNow — needs number=INC*/CHG*/PRB* + category + severity
    const servicenow = parseServiceNow(obj);
    if (servicenow) return servicenow;

    // Cisco SecureX / XDR — needs observable + disposition + type=judgement|verdict
    const securex = parseCiscoSecureX(obj);
    if (securex) return securex;

    // Cato Networks SASE JSON — needs event_type + account_id + (src_ip or dst_ip)
    const catoJson = parseCatoJson(obj);
    if (catoJson) return catoJson;

    // Nutanix Prism JSON — needs operationType + entityType + clusterUuid
    const nutanixJson = parseNutanixJson(obj);
    if (nutanixJson) return nutanixJson;

    // Google Chronicle detection — needs detection.ruleName + type=RULE_DETECTION
    const chronicle = parseChronicle(obj);
    if (chronicle) return chronicle;

    // Tenable.io cloud API — needs plugin.name + severity + asset.ipv4
    const tenableCloud = parseTenableCloud(obj);
    if (tenableCloud) return tenableCloud;

    // Cribl log pipeline — needs channel=cribl or cribl_host + message
    const cribl = (NG.has(6517353)) ? parseCribl(obj) : null; /*lit:cribl,cribl_host*/
    if (cribl) return cribl;

    // Elastic Security alerts — needs kibana.alert.rule.name + kibana.alert.severity
    const elasticSecurity = parseElasticSecurity(obj);
    if (elasticSecurity) return elasticSecurity;

    // Elastic Common Schema generic event — needs @timestamp + event.category +
    // (nested source / destination / host / network object).
    const elasticEcs = parseElasticECS(obj);
    if (elasticEcs) return elasticEcs;

    // Abnormal Security BEC/email — needs threatId + attackType + severity
    const abnormal = parseAbnormalSecurity(obj);
    if (abnormal) return abnormal;

    // Area 1 / Cloudflare Email Security — needs alert.type=BEC|PHISHING + score + sender
    const area1 = parseArea1(obj);
    if (area1) return area1;

    // Microsoft Teams compliance — needs Workload=MicrosoftTeams + Operation + UserId
    const msTeams = (NG.has(7170403)) ? parseMSTeams(obj) : null; /*lit:microsoftteams*/
    if (msTeams) return msTeams;

    // Google Drive audit — needs kind=admin#reports#activity + actor.email + drive in applicationName
    const googleDrive = (NG.has(7039342)) ? parseGoogleDrive(obj) : null; /*lit:kind*/
    if (googleDrive) return googleDrive;

    // Dropbox Business — needs events[].event_type.description + events[].actor
    const dropbox = parseDropbox(obj);
    if (dropbox) return dropbox;

    // Cisco Webex JSON — needs actorEmail + eventType + orgId
    const webexJson = parseCiscoWebexJson(obj);
    if (webexJson) return webexJson;

    // Okta v2 system log — needs eventType + actor.alternateId + client.ipAddress + uuid + published
    const oktaV2 = parseOktaV2(obj);
    if (oktaV2) return oktaV2;

    // Proofpoint TAP — needs GUID + classification + recipients[] + severity
    const proofpointTAP = parseProofpointTAP(obj);
    if (proofpointTAP) return proofpointTAP;

    // Mimecast JSON SIEM — needs type=MTA|AV|SPAM + senderAddress + recipientAddress
    const mimecastJson = parseMimecastJson(obj);
    if (mimecastJson) return mimecastJson;

    // Juniper Mist JSON — needs type + site_name + mac + (ap or site_id)
    const juniperMistJson = parseJuniperMistJson(obj);
    if (juniperMistJson) return juniperMistJson;

    // Forescout JSON — needs ip + policy_name + action + (host_name or mac_address)
    const forescoutJson = parseForescoutJson(obj);
    if (forescoutJson) return forescoutJson;

    // Tines SOAR — needs type=story_run + status + story_name
    const tines = parseTines(obj);
    if (tines) return tines;

    // Swimlane SOAR — needs applicationId + status + type=case|record|action
    const swimlane = parseSwimlaneSoar(obj);
    if (swimlane) return swimlane;

    // Global Protect JSON — needs type=globalprotect + user + srcip
    const gpJson = (NG.has(6777967)) ? parseGlobalProtectJson(obj) : null; /*lit:globalprotect*/
    if (gpJson) return gpJson;

    // CrowdStrike Humio / LogScale — needs @type=Alert|Detection + @timestamp + rule
    const humio = parseHumio(obj);
    if (humio) return humio;

    // Obsidian Security SSPM — needs type=threat|policy|anomaly + app + user.email
    const obsidian = parseObsidian(obj);
    if (obsidian) return obsidian;

    // ── Batch 161 JSON parsers — Akamai, Fastly WAF, AWS CloudFront, Azure CDN, Imperva CDN
    const b161akamaiJ = parseAkamaiJson(line); if (b161akamaiJ) return b161akamaiJ;
    const b161fastlyWafJ = parseFastlyWafJson(line); if (b161fastlyWafJ) return b161fastlyWafJ;
    const b161cloudFrontJ = parseCloudFrontJsonB161(line); if (b161cloudFrontJ) return b161cloudFrontJ;
    const b161azureCdnJ = parseAzureCdnJson(line); if (b161azureCdnJ) return b161azureCdnJ;
    const b161impervaCdnJ = parseImpervaCdnJson(line); if (b161impervaCdnJ) return b161impervaCdnJ;

    // ── Batch 162 JSON parsers — Sqreen, Contrast Security, Datadog ASM, Signal Sciences, Jscrambler
    const b162sqreenJ = parseSqreenJson(line); if (b162sqreenJ) return b162sqreenJ;
    const b162contrastSecJ = parseContrastSecJson(line); if (b162contrastSecJ) return b162contrastSecJ;
    const b162datadogAsmJ = parseDatadogAsmJson(line); if (b162datadogAsmJ) return b162datadogAsmJ;
    const b162signalSciJ = parseSignalSciJson(line); if (b162signalSciJ) return b162signalSciJ;
    const b162jscramblerJ = parseJscramblerJson(line); if (b162jscramblerJ) return b162jscramblerJ;

    // ── Batch 163 JSON parsers — Menlo Security, Authentic8, Garrison, Ericom Shield, Symantec RBI
    const b163menloJ = parseMenloJson(line); if (b163menloJ) return b163menloJ;
    const b163authentic8J = parseAuthentic8Json(line); if (b163authentic8J) return b163authentic8J;
    const b163garrisonJ = parseGarrisonJson(line); if (b163garrisonJ) return b163garrisonJ;
    const b163ericomJ = parseEricomJson(line); if (b163ericomJ) return b163ericomJ;
    const b163symantecRbiJ = parseSymantecRbiJson(line); if (b163symantecRbiJ) return b163symantecRbiJ;

    // ── Batch 164 JSON parsers — Protect AI, HiddenLayer, Robust Intelligence, CalypsoAI, ModelScan
    const b164protectAiJ = parseProtectAiJson(line); if (b164protectAiJ) return b164protectAiJ;
    const b164hiddenLayerJ = parseHiddenLayerJson(line); if (b164hiddenLayerJ) return b164hiddenLayerJ;
    const b164robustIntelJ = parseRobustIntelJson(line); if (b164robustIntelJ) return b164robustIntelJ;
    const b164calypsoAiJ = parseCalypsoAiJson(line); if (b164calypsoAiJ) return b164calypsoAiJ;
    const b164modelScanJ = parseModelScanJson(line); if (b164modelScanJ) return b164modelScanJ;

    // ── Batch 166 JSON parsers — Snyk IaC, Checkov, KICS, Terrascan, tfsec
    const b166snykIacJ = parseSnykIacJson(line); if (b166snykIacJ) return b166snykIacJ;
    const b166checkovJ = parseCheckovB166Json(line); if (b166checkovJ) return b166checkovJ;
    const b166kicsJ = parseKicsJson(line); if (b166kicsJ) return b166kicsJ;
    const b166terrascanJ = parseTerrascanB166Json(line); if (b166terrascanJ) return b166terrascanJ;
    const b166tfsecJ = parseTfsecB166Json(line); if (b166tfsecJ) return b166tfsecJ;

    // ── Batch 167 JSON parsers — Tracee, Tetragon, KubeArmor extended, Sysdig Secure, Falcosidekick
    const b167traceeJ = parseTraceeB167Json(line); if (b167traceeJ) return b167traceeJ;
    const b167tetragonJ = parseTetragonB167Json(line); if (b167tetragonJ) return b167tetragonJ;
    const b167kubeArmorExtJ = parseKubeArmorExtJson(line); if (b167kubeArmorExtJ) return b167kubeArmorExtJ;
    const b167sysdigSecureJ = parseSysdigSecureB167Json(line); if (b167sysdigSecureJ) return b167sysdigSecureJ;
    const b167falcosidekickJ = parseFalcosidekickJson(line); if (b167falcosidekickJ) return b167falcosidekickJ;

    // ── Batch 168 JSON parsers — CyberArk PSM, BeyondTrust PSM, Wallix Session Mgr, Centrify, SSH Bastion
    const b168cyberArkPsmJ = parseCyberArkPsmJson(line); if (b168cyberArkPsmJ) return b168cyberArkPsmJ;
    const b168beyondTrustPsmJ = parseBeyondTrustPsmJson(line); if (b168beyondTrustPsmJ) return b168beyondTrustPsmJ;
    const b168wallixSessionJ = parseWallixSessionJson(line); if (b168wallixSessionJ) return b168wallixSessionJ;
    const b168centrifyJ = parseCentrifyJson(line); if (b168centrifyJ) return b168centrifyJ;
    const b168sshBastionJ = parseSshBastionJson(line); if (b168sshBastionJ) return b168sshBastionJ;

    // ── Batch 169 JSON parsers — Corelight extended, ExtraHop extended, Gigamon, Plixer Scrutinizer, NetFlow
    const b169corelight2J = parseCorelight2Json(line); if (b169corelight2J) return b169corelight2J;
    const b169extraHopExtJ = parseExtraHopExtJson(line); if (b169extraHopExtJ) return b169extraHopExtJ;
    const b169gigamonJ = parseGigamonJson(line); if (b169gigamonJ) return b169gigamonJ;
    const b169scrutinizerJ = parseScrutinizerJson(line); if (b169scrutinizerJ) return b169scrutinizerJ;
    const b169netflowJ = parseNetflowB169Json(line); if (b169netflowJ) return b169netflowJ;

    // ── Batch 171 JSON parsers — Tines extended, Torq extended, Swimlane extended, Shuffle extended, D3 Security
    const b171tinesExtJ = parseTinesExtJson(line); if (b171tinesExtJ) return b171tinesExtJ;
    const b171torqExtJ = parseTorqExtJson(line); if (b171torqExtJ) return b171torqExtJ;
    const b171swimlaneJ = parseSwimlaneSyslogJson(line); if (b171swimlaneJ) return b171swimlaneJ;
    const b171shuffleJ = parseShuffleJson(line); if (b171shuffleJ) return b171shuffleJ;
    const b171d3SecurityJ = parseD3SecurityB171Json(line); if (b171d3SecurityJ) return b171d3SecurityJ;

    // ── Batch 172 JSON parsers — Symantec DLP ext, McAfee DLP ext, Zscaler DLP, Netskope DLP, Broadcom DLP
    const b172symantecDlpExtJ = parseSymantecDlpExtJson(line); if (b172symantecDlpExtJ) return b172symantecDlpExtJ;
    const b172mcAfeeDlpExtJ = parseMcAfeeDlpExtJson(line); if (b172mcAfeeDlpExtJ) return b172mcAfeeDlpExtJ;
    const b172zscalerDlpJ = parseZscalerDlpJson(line); if (b172zscalerDlpJ) return b172zscalerDlpJ;
    const b172netskopesDlpJ = parseNetskopesDlpJson(line); if (b172netskopesDlpJ) return b172netskopesDlpJ;
    const b172broadcomDlpJ = parseBroadcomDlpJson(line); if (b172broadcomDlpJ) return b172broadcomDlpJ;

    // ── Batch 173 JSON parsers — Recorded Future ext, Mandiant Advantage, ThreatQ ext, Anomali ext, Cyware
    const b173recordedFutureExtJ = parseRecordedFutureExtJson(line); if (b173recordedFutureExtJ) return b173recordedFutureExtJ;
    const b173mandiantAdvJ = parseMandiantAdvJson(line); if (b173mandiantAdvJ) return b173mandiantAdvJ;
    const b173threatQExtJ = parseThreatQExtJson(line); if (b173threatQExtJ) return b173threatQExtJ;
    const b173anomaliExtJ = parseAnomaliExtJson(line); if (b173anomaliExtJ) return b173anomaliExtJ;
    const b173cywareJ = parseCywareB173Json(line); if (b173cywareJ) return b173cywareJ;

    // ── Batch 174 JSON parsers — Verifone, Ingenico, NCR, Toast POS, Square
    const b174verifoneJ = parseVerifoneJson(line); if (b174verifoneJ) return b174verifoneJ;
    const b174ingenicoJ = parseIngenicoJson(line); if (b174ingenicoJ) return b174ingenicoJ;
    const b174ncrJ = parseNcrJson(line); if (b174ncrJ) return b174ncrJ;
    const b174toastPosJ = parseToastPosJson(line); if (b174toastPosJ) return b174toastPosJ;
    const b174squareJ = parseSquareJson(line); if (b174squareJ) return b174squareJ;

    // ── Batch 186 JSON parsers — Veriato, Teramind, Awareness Technologies, ObserveIT, Dtex Systems
    const b186veriatoJ = parseVeriatoJson(line); if (b186veriatoJ) return b186veriatoJ;
    const b186teramindJ = parseTeramindJson(line); if (b186teramindJ) return b186teramindJ;
    const b186awarenessTechJ = parseAwarenessTechJson(line); if (b186awarenessTechJ) return b186awarenessTechJ;
    const b186observeItJ = parseObserveItJson(line); if (b186observeItJ) return b186observeItJ;
    const b186dtexJ = parseDtexJson(line); if (b186dtexJ) return b186dtexJ;

    // ── Batch 187 JSON parsers — Cisco ISE ext, Aruba ClearPass ext, Forescout ext, Bradford Networks, Pulse Policy Secure
    const b187ciscoIseExtJ = parseCiscoIseExtJson(line); if (b187ciscoIseExtJ) return b187ciscoIseExtJ;
    const b187arubaClearPassExtJ = parseArubaClearPassExtJson(line); if (b187arubaClearPassExtJ) return b187arubaClearPassExtJ;
    const b187forescoutExtJ = parseForescoutExtJson(line); if (b187forescoutExtJ) return b187forescoutExtJ;
    const b187bradfordNacJ = parseBradfordNacJson(line); if (b187bradfordNacJ) return b187bradfordNacJ;
    const b187pulsePolicyJ = parsePulsePolicyJson(line); if (b187pulsePolicyJ) return b187pulsePolicyJ;

    // ── Batch 188 JSON parsers — Tanium extended, Carbon Black extended, Cybereason ext, ReaQta, Morphisec ext
    const b188taniumExtJ = parseTaniumExtJson(line); if (b188taniumExtJ) return b188taniumExtJ;
    const b188carbonBlackExtJ = parseCarbonBlackExtJson(line); if (b188carbonBlackExtJ) return b188carbonBlackExtJ;
    const b188cybereasonExtJ = parseCybereasonExtJson(line); if (b188cybereasonExtJ) return b188cybereasonExtJ;
    const b188reaQtaExtJ = parseReaQtaExtJson(line); if (b188reaQtaExtJ) return b188reaQtaExtJ;
    const b188morphisecExtJ = parseMorphisecExtJson(line); if (b188morphisecExtJ) return b188morphisecExtJ;

    // ── Batch 189 JSON parsers — Terraform Cloud, Pulumi, AWS CDK, Crossplane, Ansible Tower ext
    const b189terraformCloudJ = parseTerraformCloudJson(line); if (b189terraformCloudJ) return b189terraformCloudJ;
    const b189pulumiJ = parsePulumiJson(line); if (b189pulumiJ) return b189pulumiJ;
    const b189awsCdkJ = parseAwsCdkJson(line); if (b189awsCdkJ) return b189awsCdkJ;
    const b189crossplaneJ = parseCrossplaneB189Json(line); if (b189crossplaneJ) return b189crossplaneJ;
    const b189ansibleTowerExtJ = parseAnsibleTowerExtJson(line); if (b189ansibleTowerExtJ) return b189ansibleTowerExtJ;

    // ── Batch 191 JSON parsers — Cyborg Security, EclecticIQ, Recorded Future Hunt, ThreatQuotient Hunt, MITRE Navigator
    const b191cyborgSecurityJ = parseCyborgSecurityJson(line); if (b191cyborgSecurityJ) return b191cyborgSecurityJ;
    const b191eclecticIqJ = parseEclecticIqJson(line); if (b191eclecticIqJ) return b191eclecticIqJ;
    const b191rfHuntJ = parseRfHuntJson(line); if (b191rfHuntJ) return b191rfHuntJ;
    const b191tqHuntJ = parseTqHuntJson(line); if (b191tqHuntJ) return b191tqHuntJ;
    const b191mitreNavJ = parseMitreNavJson(line); if (b191mitreNavJ) return b191mitreNavJ;

    // ── Batch 192 JSON parsers — BitSight, SecurityScorecard, RiskRecon, Panorays, UpGuard
    const b192bitSightJ = parseBitSightJson(line); if (b192bitSightJ) return b192bitSightJ;
    const b192securityScorecardJ = parseSecurityScorecardB192Json(line); if (b192securityScorecardJ) return b192securityScorecardJ;
    const b192riskReconJ = parseRiskReconB192Json(line); if (b192riskReconJ) return b192riskReconJ;
    const b192panoraysJ = parsePanoraysJson(line); if (b192panoraysJ) return b192panoraysJ;
    const b192upGuardJ = parseUpGuardJson(line); if (b192upGuardJ) return b192upGuardJ;

    // ── Batch 193 JSON parsers — Proofpoint TAP ext, Mimecast ext, Barracuda Email ext, Cisco Email ext, Agari ext
    const b193proofpointTapExtJ = parseProofpointTapExtJson(line); if (b193proofpointTapExtJ) return b193proofpointTapExtJ;
    const b193mimecastExtJ = parseMimecastExtJson(line); if (b193mimecastExtJ) return b193mimecastExtJ;
    const b193barracudaEmailExtJ = parseBarracudaEmailExtJson(line); if (b193barracudaEmailExtJ) return b193barracudaEmailExtJ;
    const b193ciscoEmailExtJ = parseCiscoEmailExtJson(line); if (b193ciscoEmailExtJ) return b193ciscoEmailExtJ;
    const b193agariExtJ = parseAgariExtJson(line); if (b193agariExtJ) return b193agariExtJ;

    // ── Batch 194 JSON parsers — kube-bench, kube-hunter, Polaris, OPA Gatekeeper, Kyverno
    const b194kubeBenchJ = parseKubeBenchB194Json(line); if (b194kubeBenchJ) return b194kubeBenchJ;
    const b194kubeHunterJ = parseKubeHunterB194Json(line); if (b194kubeHunterJ) return b194kubeHunterJ;
    const b194polarisJ = parsePolarisJson(line); if (b194polarisJ) return b194polarisJ;
    const b194opaGatekeeperJ = parseOpaGatekeeperJson(line); if (b194opaGatekeeperJ) return b194opaGatekeeperJ;
    const b194kyvernoJ = parseKyvernoB194Json(line); if (b194kyvernoJ) return b194kyvernoJ;

    // ── Batch 196 JSON parsers — Sysdig extended, Lacework extended, Prisma Cloud Compute, Aqua Wave, Orca extended
    const b196sysdigJ = parseSysdigB196Json(line); if (b196sysdigJ) return b196sysdigJ;
    const b196laceworkJ = parseLaceworkB196Json(line); if (b196laceworkJ) return b196laceworkJ;
    const b196prismaComputeJ = parsePrismaComputeJson(line); if (b196prismaComputeJ) return b196prismaComputeJ;
    const b196aquaWaveJ = parseAquaWaveB196Json(line); if (b196aquaWaveJ) return b196aquaWaveJ;
    const b196orcaJ = parseOrcaB196Json(line); if (b196orcaJ) return b196orcaJ;

    // ── Batch 197 JSON parsers — Veeam ext, Cohesity ext, Rubrik ext, Druva, Acronis
    const b197veeamExtJ = parseVeeamExtJson(line); if (b197veeamExtJ) return b197veeamExtJ;
    const b197cohesityExtJ = parseCohesityExtJson(line); if (b197cohesityExtJ) return b197cohesityExtJ;
    const b197rubrikExtJ = parseRubrikExtJson(line); if (b197rubrikExtJ) return b197rubrikExtJ;
    const b197druvaJ = parseDruvaJson(line); if (b197druvaJ) return b197druvaJ;
    const b197acronisJ = parseAcronisB197Json(line); if (b197acronisJ) return b197acronisJ;

    // ── Batch 198 JSON parsers — Infoblox ext, BlueCat, Men&Mice, EfficientIP, Cisco Umbrella ext
    const b198infobloxExtJ = parseInfobloxExtJson(line); if (b198infobloxExtJ) return b198infobloxExtJ;
    const b198blueCatJ = parseBlueCatJson(line); if (b198blueCatJ) return b198blueCatJ;
    const b198menAndMiceJ = parseMenAndMiceJson(line); if (b198menAndMiceJ) return b198menAndMiceJ;
    const b198efficientIpJ = parseEfficientIpJson(line); if (b198efficientIpJ) return b198efficientIpJ;
    const b198umbrellaExtJ = parseUmbrellaExtJson(line); if (b198umbrellaExtJ) return b198umbrellaExtJ;

    // ── Batch 199 JSON parsers — Vulners, VulnDB, NVD feeds, EPSS, AttackerKB
    const b199vulnersJ = parseVulnersJson(line); if (b199vulnersJ) return b199vulnersJ;
    const b199vulnDbJ = parseVulnDbJson(line); if (b199vulnDbJ) return b199vulnDbJ;
    const b199nvdFeedJ = parseNvdFeedJson(line); if (b199nvdFeedJ) return b199nvdFeedJ;
    const b199epssJ = parseEpssJson(line); if (b199epssJ) return b199epssJ;
    const b199attackerKbJ = parseAttackerKbJson(line); if (b199attackerKbJ) return b199attackerKbJ;

    // ── Batch 200 JSON parsers — AWS Security Lake, Azure Sentinel ext, GCP Chronicle, Google SecOps, Elastic Security ext
    const b200awsSecLakeJ = parseAwsSecLakeJson(line); if (b200awsSecLakeJ) return b200awsSecLakeJ;
    const b200azureSentinelExtJ = parseAzureSentinelExtJson(line); if (b200azureSentinelExtJ) return b200azureSentinelExtJ;
    const b200gcpChronicleJ = parseGcpChronicleJson(line); if (b200gcpChronicleJ) return b200gcpChronicleJ;
    const b200googleSecOpsJ = parseGoogleSecOpsJson(line); if (b200googleSecOpsJ) return b200googleSecOpsJ;
    const b200elasticSecExtJ = parseElasticSecExtJson(line); if (b200elasticSecExtJ) return b200elasticSecExtJ;

    // ── Batch 195 JSON parsers — Minerva Labs, Deep Instinct ext, Malwarebytes ext, Bitdefender ext, GridinSoft
    const b195minervaLabsJ = parseMinervaLabsJson(line); if (b195minervaLabsJ) return b195minervaLabsJ;
    const b195deepInstinctExtJ = parseDeepInstinctExtB195Json(line); if (b195deepInstinctExtJ) return b195deepInstinctExtJ;
    const b195malwarebytesExtJ = parseMalwarebytesExtB195Json(line); if (b195malwarebytesExtJ) return b195malwarebytesExtJ;
    const b195bitdefenderExtJ = parseBitdefenderExtB195Json(line); if (b195bitdefenderExtJ) return b195bitdefenderExtJ;
    const b195gridinSoftJ = parseGridinSoftJson(line); if (b195gridinSoftJ) return b195gridinSoftJ;

    // ── Batch 190 JSON parsers — OneTrust ext, TrustArc, Privitar, BigID ext, Securiti.ai ext
    const b190oneTrustExtJ = parseOneTrustExtJson(line); if (b190oneTrustExtJ) return b190oneTrustExtJ;
    const b190trustArcJ = parseTrustArcJson(line); if (b190trustArcJ) return b190trustArcJ;
    const b190privitarJ = parsePrivitarJson(line); if (b190privitarJ) return b190privitarJ;
    const b190bigIdExtJ = parseBigIdExtJson(line); if (b190bigIdExtJ) return b190bigIdExtJ;
    const b190securitiAiJ = parseSecuritiAiJson(line); if (b190securitiAiJ) return b190securitiAiJ;

    // ── Batch 185 JSON parsers — Lenel, Software House, Genetec, Milestone XProtect, Bosch Video
    const b185lenelJ = parseLenelJson(line); if (b185lenelJ) return b185lenelJ;
    const b185softwareHouseJ = parseSoftwareHouseJson(line); if (b185softwareHouseJ) return b185softwareHouseJ;
    const b185genetecJ = parseGenetecJson(line); if (b185genetecJ) return b185genetecJ;
    const b185milestoneXprotectJ = parseMilestoneXprotectJson(line); if (b185milestoneXprotectJ) return b185milestoneXprotectJ;
    const b185boschVideoJ = parseBoschVideoJson(line); if (b185boschVideoJ) return b185boschVideoJ;

    // ── Batch 184 JSON parsers — NetApp ONTAP ext, Pure Storage, Dell PowerStore, HPE Nimble, IBM Spectrum
    const b184netAppOntapExtJ = parseNetAppOntapExtJson(line); if (b184netAppOntapExtJ) return b184netAppOntapExtJ;
    const b184pureStorageJ = parsePureStorageJson(line); if (b184pureStorageJ) return b184pureStorageJ;
    const b184dellPowerStoreJ = parseDellPowerStoreJson(line); if (b184dellPowerStoreJ) return b184dellPowerStoreJ;
    const b184hpeNimbleJ = parseHpeNimbleJson(line); if (b184hpeNimbleJ) return b184hpeNimbleJ;
    const b184ibmSpectrumJ = parseIbmSpectrumJson(line); if (b184ibmSpectrumJ) return b184ibmSpectrumJ;

    // ── Batch 183 JSON parsers — Citrix ADC/NetScaler, F5 BIG-IP ext, Radware, A10 Networks, Avi Networks
    const b183citrixAdcJ = parseCitrixAdcJson(line); if (b183citrixAdcJ) return b183citrixAdcJ;
    const b183f5BigIpExtJ = parseF5BigIpExtJson(line); if (b183f5BigIpExtJ) return b183f5BigIpExtJ;
    const b183radwareJ = parseRadwareJson(line); if (b183radwareJ) return b183radwareJ;
    const b183a10NetworksJ = parseA10NetworksJson(line); if (b183a10NetworksJ) return b183a10NetworksJ;
    const b183aviNetworksJ = parseAviNetworksJson(line); if (b183aviNetworksJ) return b183aviNetworksJ;

    // ── Batch 182 JSON parsers — IBM z/OS, IBM RACF ext, CA ACF2, Top Secret, Broadcom zSecure
    const b182zosJ = parseZosJson(line); if (b182zosJ) return b182zosJ;
    const b182racfExtJ = parseRacfExtJson(line); if (b182racfExtJ) return b182racfExtJ;
    const b182caAcf2J = parseCaAcf2Json(line); if (b182caAcf2J) return b182caAcf2J;
    const b182topSecretJ = parseTopSecretJson(line); if (b182topSecretJ) return b182topSecretJ;
    const b182zSecureJ = parseZSecureJson(line); if (b182zSecureJ) return b182zSecureJ;

    // ── Batch 181 JSON parsers — Imperva DAM, IBM Guardium ext, Oracle Audit Vault, McAfee DAM, Trustwave DbProtect
    const b181impervaDamJ = parseImpervaDamJson(line); if (b181impervaDamJ) return b181impervaDamJ;
    const b181guardiumExtJ = parseGuardiumExtJson(line); if (b181guardiumExtJ) return b181guardiumExtJ;
    const b181oracleAuditVaultJ = parseOracleAuditVaultJson(line); if (b181oracleAuditVaultJ) return b181oracleAuditVaultJ;
    const b181mcAfeeDamJ = parseMcAfeeDamB181Json(line); if (b181mcAfeeDamJ) return b181mcAfeeDamJ;
    const b181trustwaveDbJ = parseTrustwaveDbJson(line); if (b181trustwaveDbJ) return b181trustwaveDbJ;

    // ── Batch 180 JSON parsers — Ericsson OSS, Nokia NetAct, Huawei U2000, Cisco IOS XR, Juniper JunOS extended
    const b180ericssonOssJ = parseEricssonOssJson(line); if (b180ericssonOssJ) return b180ericssonOssJ;
    const b180nokiaNetActJ = parseNokiaNetActJson(line); if (b180nokiaNetActJ) return b180nokiaNetActJ;
    const b180huaweiU2000J = parseHuaweiU2000Json(line); if (b180huaweiU2000J) return b180huaweiU2000J;
    const b180ciscoIosXrJ = parseCiscoIosXrJson(line); if (b180ciscoIosXrJ) return b180ciscoIosXrJ;
    const b180junosExtJ = parseJunosExtJson(line); if (b180junosExtJ) return b180junosExtJ;

    // ── Batch 179 JSON parsers — Akamai Game Shield, AWS GameLift, Cloudflare Gaming, Riot Games Vanguard, Steam Guard
    const b179gameShieldJ = parseGameShieldJson(line); if (b179gameShieldJ) return b179gameShieldJ;
    const b179gameLiftJ = parseGameLiftJson(line); if (b179gameLiftJ) return b179gameLiftJ;
    const b179cfGamingJ = parseCfGamingJson(line); if (b179cfGamingJ) return b179cfGamingJ;
    const b179vanguardJ = parseVanguardJson(line); if (b179vanguardJ) return b179vanguardJ;
    const b179steamGuardJ = parseSteamGuardJson(line); if (b179steamGuardJ) return b179steamGuardJ;

    // ── Batch 178 JSON parsers — Johnson Controls, Siemens Desigo, Honeywell BMS, Schneider BMS, Delta Controls
    const b178johnsonCtrlJ = parseJohnsonCtrlJson(line); if (b178johnsonCtrlJ) return b178johnsonCtrlJ;
    const b178siemensDesigoJ = parseSiemensDesigoJson(line); if (b178siemensDesigoJ) return b178siemensDesigoJ;
    const b178honeywellBmsJ = parseHoneywellBmsJson(line); if (b178honeywellBmsJ) return b178honeywellBmsJ;
    const b178schneiderBmsJ = parseSchneiderBmsJson(line); if (b178schneiderBmsJ) return b178schneiderBmsJ;
    const b178deltaControlsJ = parseDeltaControlsJson(line); if (b178deltaControlsJ) return b178deltaControlsJ;

    // ── Batch 177 JSON parsers — Argus Cyber, GuardKnox, Upstream, C2A Security, AUTOCRYPT
    const b177argusCyberJ = parseArgusCyberJson(line); if (b177argusCyberJ) return b177argusCyberJ;
    const b177guardKnoxJ = parseGuardKnoxJson(line); if (b177guardKnoxJ) return b177guardKnoxJ;
    const b177upstreamJ = parseUpstreamJson(line); if (b177upstreamJ) return b177upstreamJ;
    const b177c2aSecurityJ = parseC2ASecurityJson(line); if (b177c2aSecurityJ) return b177c2aSecurityJ;
    const b177autocryptJ = parseAutocryptJson(line); if (b177autocryptJ) return b177autocryptJ;

    // ── Batch 176 JSON parsers — GE Grid Solutions, Siemens Energy, Schneider Electric, ABB, Honeywell Forge Energy
    const b176geGridJ = parseGeGridJson(line); if (b176geGridJ) return b176geGridJ;
    const b176siemensEnergyJ = parseSiemensEnergyJson(line); if (b176siemensEnergyJ) return b176siemensEnergyJ;
    const b176schneiderElecJ = parseSchneiderElecJson(line); if (b176schneiderElecJ) return b176schneiderElecJ;
    const b176abbJ = parseAbbJson(line); if (b176abbJ) return b176abbJ;
    const b176honeywellEnergyJ = parseHoneywellEnergyJson(line); if (b176honeywellEnergyJ) return b176honeywellEnergyJ;

    // ── Batch 175 JSON parsers — Relativity, Nuix, Exterro, ZL Technologies, Veritas eDiscovery
    const b175relativityJ = parseRelativityJson(line); if (b175relativityJ) return b175relativityJ;
    const b175nuixJ = parseNuixJson(line); if (b175nuixJ) return b175nuixJ;
    const b175exterroJ = parseExterroJson(line); if (b175exterroJ) return b175exterroJ;
    const b175zlTechJ = parseZlTechJson(line); if (b175zlTechJ) return b175zlTechJ;
    const b175veritasEdiscJ = parseVeritasEdiscJson(line); if (b175veritasEdiscJ) return b175veritasEdiscJ;

    // ── Batch 170 JSON parsers — Iridium, Inmarsat, Starlink, AWS IoT Core, Azure IoT Hub
    const b170iridiumJ = parseIridiumJson(line); if (b170iridiumJ) return b170iridiumJ;
    const b170inmarsatJ = parseInmarsatJson(line); if (b170inmarsatJ) return b170inmarsatJ;
    const b170starlinkJ = parseStarlinkJson(line); if (b170starlinkJ) return b170starlinkJ;
    const b170awsIotJ = parseAwsIotJson(line); if (b170awsIotJ) return b170awsIotJ;
    const b170azureIotJ = parseAzureIotJson(line); if (b170azureIotJ) return b170azureIotJ;

    // ── Batch 165 JSON parsers — IBM Quantum-Safe, Thales PQC, Entrust PQC, Palo Alto PQC, AWS KMS PQC
    const b165ibmQuantumSafeJ = parseIbmQuantumSafeJson(line); if (b165ibmQuantumSafeJ) return b165ibmQuantumSafeJ;
    const b165thalesPqcJ = parseThalesPqcJson(line); if (b165thalesPqcJ) return b165thalesPqcJ;
    const b165entrustPqcJ = parseEntrustPqcJson(line); if (b165entrustPqcJ) return b165entrustPqcJ;
    const b165paloPqcJ = parsePaloPqcJson(line); if (b165paloPqcJ) return b165paloPqcJ;
    const b165kmsPqcJ = parseKmsPqcJson(line); if (b165kmsPqcJ) return b165kmsPqcJ;

    // ── Batch 160 JSON parsers — AWS Lambda, Azure Functions, GCP Cloud Functions, Cloudflare Workers, Fastly Compute
    const b160lambdaJ = parseLambdaJson(line); if (b160lambdaJ) return b160lambdaJ;
    const b160azureFuncJ = parseAzureFuncJson(line); if (b160azureFuncJ) return b160azureFuncJ;
    const b160gcpFuncJ = parseGcpFuncJson(line); if (b160gcpFuncJ) return b160gcpFuncJ;
    const b160cfWorkersJ = parseCfWorkersJson(line); if (b160cfWorkersJ) return b160cfWorkersJ;
    const b160fastlyComputeJ = parseFastlyComputeJson(line); if (b160fastlyComputeJ) return b160fastlyComputeJ;

    // ── Batch 159 JSON parsers — Istio, Envoy, Linkerd, Consul Connect, AWS App Mesh
    const b159istioJ = parseIstioJsonB159(line); if (b159istioJ) return b159istioJ;
    const b159envoyJ = parseEnvoyJson(line); if (b159envoyJ) return b159envoyJ;
    const b159linkerdJ = parseLinkerdJsonB159(line); if (b159linkerdJ) return b159linkerdJ;
    const b159consulConnectJ = parseConsulConnectJsonB159(line); if (b159consulConnectJ) return b159consulConnectJ;
    const b159appMeshJ = parseAppMeshJson(line); if (b159appMeshJ) return b159appMeshJ;

    // ── Batch 158 JSON parsers — Kafka, RabbitMQ, ActiveMQ, NATS, Apache Pulsar
    const b158kafkaJ = parseKafkaJson(line); if (b158kafkaJ) return b158kafkaJ;
    const b158rabbitMqJ = parseRabbitMqJson(line); if (b158rabbitMqJ) return b158rabbitMqJ;
    const b158activeMqJ = parseActiveMqJson(line); if (b158activeMqJ) return b158activeMqJ;
    const b158natsJ = parseNatsJson(line); if (b158natsJ) return b158natsJ;
    const b158pulsarJ = parsePulsarJson(line); if (b158pulsarJ) return b158pulsarJ;

    // ── Batch 157 JSON parsers — GitHub Advanced Security, GitLab SAST, Bitbucket, Azure DevOps, Gerrit
    const b157githubAdvSecJ = parseGithubAdvSecJson(line); if (b157githubAdvSecJ) return b157githubAdvSecJ;
    const b157gitlabSastJ = parseGitlabSastJson(line); if (b157gitlabSastJ) return b157gitlabSastJ;
    const b157bitbucketJ = parseBitbucketJsonB157(line); if (b157bitbucketJ) return b157bitbucketJ;
    const b157azureDevOpsJ = parseAzureDevOpsJson(line); if (b157azureDevOpsJ) return b157azureDevOpsJ;
    const b157gerritJ = parseGerritJson(line); if (b157gerritJ) return b157gerritJ;

    // ── Batch 156 JSON parsers — SLSA, Sigstore, in-toto, FOSSA, Dependency-Track
    const b156slsaJ = parseSlsaJson(line); if (b156slsaJ) return b156slsaJ;
    const b156sigstoreJ = parseSigstoreJson(line); if (b156sigstoreJ) return b156sigstoreJ;
    const b156inTotoJ = parseInTotoJsonB156(line); if (b156inTotoJ) return b156inTotoJ;
    const b156fossaJ = parseFossaJson(line); if (b156fossaJ) return b156fossaJ;
    const b156depTrackJ = parseDepTrackJson(line); if (b156depTrackJ) return b156depTrackJ;

    // ── Batch 155 JSON parsers — KnowBe4, Proofpoint SA, Cofense, Infosec IQ, Mimecast Awareness
    const b155knowBe4J = parseKnowBe4JsonB155(line); if (b155knowBe4J) return b155knowBe4J;
    const b155proofpointSaJ = parseProofpointSaJson(line); if (b155proofpointSaJ) return b155proofpointSaJ;
    const b155cofenseJ = parseCofenseB155Json(line); if (b155cofenseJ) return b155cofenseJ;
    const b155infosecIqJ = parseInfosecIqJson(line); if (b155infosecIqJ) return b155infosecIqJ;
    const b155mimecastAwareJ = parseMimecastAwareJson(line); if (b155mimecastAwareJ) return b155mimecastAwareJ;

    // ── Batch 154 JSON parsers — Snowflake ext, Databricks, BigQuery ext, Redshift ext, Palantir
    const b154snowflakeExtJ = parseSnowflakeExtJson(line); if (b154snowflakeExtJ) return b154snowflakeExtJ;
    const b154databricksExtJ = parseDatabricksExtJson(line); if (b154databricksExtJ) return b154databricksExtJ;
    const b154bigQueryExtJ = parseBigQueryExtJson(line); if (b154bigQueryExtJ) return b154bigQueryExtJ;
    const b154redshiftExtJ = parseRedshiftExtJson(line); if (b154redshiftExtJ) return b154redshiftExtJ;
    const b154palantirJ = parsePalantirJson(line); if (b154palantirJ) return b154palantirJ;

    // ── Batch 153 JSON parsers — Datadog APM, New Relic extended, Dynatrace extended, AppDynamics, Elastic APM
    const b153datadogApmJ = parseDatadogApmJson(line); if (b153datadogApmJ) return b153datadogApmJ;
    const b153newRelicExtJ = parseNewRelicExtJson(line); if (b153newRelicExtJ) return b153newRelicExtJ;
    const b153dynatraceExtJ = parseDynatraceExtJson(line); if (b153dynatraceExtJ) return b153dynatraceExtJ;
    const b153appDynamicsJ = parseAppDynamicsJson(line); if (b153appDynamicsJ) return b153appDynamicsJ;
    const b153elasticApmJ = parseElasticApmJson(line); if (b153elasticApmJ) return b153elasticApmJ;

    // ── Batch 152 JSON parsers — Wiz extended, Orca extended, Lacework extended, Prisma Cloud extended, Aqua Wave
    const b152wizExtJ = parseWizExtJson(line); if (b152wizExtJ) return b152wizExtJ;
    const b152orcaExtJ = parseOrcaExtJson(line); if (b152orcaExtJ) return b152orcaExtJ;
    const b152laceworkExtJ = parseLaceworkExtJson(line); if (b152laceworkExtJ) return b152laceworkExtJ;
    const b152prismaExtJ = parsePrismaExtJson(line); if (b152prismaExtJ) return b152prismaExtJ;
    const b152aquaWaveJ = parseAquaWaveJson(line); if (b152aquaWaveJ) return b152aquaWaveJ;

    // ── Batch 151 JSON parsers — OSIsoft PI, GE Proficy, Honeywell Experion, Emerson DeltaV, Yokogawa Centum
    const b151osiSoftPiJ = parseOsiSoftPiJson(line); if (b151osiSoftPiJ) return b151osiSoftPiJ;
    const b151geProficyJ = parseGeProficyJson(line); if (b151geProficyJ) return b151geProficyJ;
    const b151honeywellExpJ = parseHoneywellExperionJson(line); if (b151honeywellExpJ) return b151honeywellExpJ;
    const b151emersonDeltaVJ = parseEmersonDeltaVJson(line); if (b151emersonDeltaVJ) return b151emersonDeltaVJ;
    const b151yokogawaJ = parseYokogawaJson(line); if (b151yokogawaJ) return b151yokogawaJ;

    // ── Batch 150 JSON parsers — Epic EHR, Cerner, Meditech, Imprivata, Nuance
    const b150epicEhrJ = parseEpicEhrJson(line); if (b150epicEhrJ) return b150epicEhrJ;
    const b150cernerJ = parseCernerJson(line); if (b150cernerJ) return b150cernerJ;
    const b150meditechJ = parseMeditechJson(line); if (b150meditechJ) return b150meditechJ;
    const b150imprivataJ = parseImprivataJson(line); if (b150imprivataJ) return b150imprivataJ;
    const b150nuanceJ = parseNuanceJson(line); if (b150nuanceJ) return b150nuanceJ;

    // ── Batch 149 JSON parsers — Actimize, NICE Actimize, Bottomline, Featurespace, BioCatch
    const b149actimizeJ = parseActimizeJsonB149(line); if (b149actimizeJ) return b149actimizeJ;
    const b149niceActimizeJ = parseNiceActimizeJson(line); if (b149niceActimizeJ) return b149niceActimizeJ;
    const b149bottomlineJ = parseBottomlineJson(line); if (b149bottomlineJ) return b149bottomlineJ;
    const b149featurespaceJ = parseFeaturespaceJsonB149(line); if (b149featurespaceJ) return b149featurespaceJ;
    const b149bioCatchJ = parseBioCatchJson(line); if (b149bioCatchJ) return b149bioCatchJ;

    // ── Batch 148 JSON parsers — BeyondCorp, Cloudflare Access, Zscaler ZPA, Netskope ZTNA, Illumio
    const b148beyondCorpJ = parseBeyondCorpJson(line); if (b148beyondCorpJ) return b148beyondCorpJ;
    const b148cfAccessJ = parseCfAccessJson(line); if (b148cfAccessJ) return b148cfAccessJ;
    const b148zscalerZpaJ = parseZscalerZpaJson(line); if (b148zscalerZpaJ) return b148zscalerZpaJ;
    const b148netskopeJ = parseNetskopeB148Json(line); if (b148netskopeJ) return b148netskopeJ;
    const b148illumioJ = parseIllumioJson(line); if (b148illumioJ) return b148illumioJ;

    // ── Batch 147 JSON parsers — Logstash, Fluentd, Vector, Cribl Stream, Graylog extended
    const b147logstashJ = parseLogstashJsonB147(line); if (b147logstashJ) return b147logstashJ;
    const b147fluentdJ = parseFluentdJsonB147(line); if (b147fluentdJ) return b147fluentdJ;
    const b147vectorJ = parseVectorJson(line); if (b147vectorJ) return b147vectorJ;
    const b147criblJ = parseCriblJsonB147(line); if (b147criblJ) return b147criblJ;
    const b147graylogExtJ = parseGraylogExtJson(line); if (b147graylogExtJ) return b147graylogExtJ;

    // ── Batch 146 JSON parsers — Falco extended, Sysdig, Aqua Security, Anchore, Snyk Container
    const b146falcoExtJ = parseFalcoExtJson(line); if (b146falcoExtJ) return b146falcoExtJ;
    const b146sysdigJ = parseSysdigB146Json(line); if (b146sysdigJ) return b146sysdigJ;
    const b146aquaSecurityJ = parseAquaSecurityJsonB146(line); if (b146aquaSecurityJ) return b146aquaSecurityJ;
    const b146anchoreJ = parseAnchoreJsonB146(line); if (b146anchoreJ) return b146anchoreJ;
    const b146snykContainerJ = parseSnykContainerJson(line); if (b146snykContainerJ) return b146snykContainerJ;

    // ── Batch 145 JSON parsers — Cisco WLC ext, Aruba ClearPass, Ruckus ext, Juniper Mist ext, FortiAP
    const b145ciscoWlcExtJ = parseCiscoWlcExtJson(line); if (b145ciscoWlcExtJ) return b145ciscoWlcExtJ;
    const b145arubaClpJ = parseArubaClpJson(line); if (b145arubaClpJ) return b145arubaClpJ;
    const b145ruckusExtJ = parseRuckusExtJson(line); if (b145ruckusExtJ) return b145ruckusExtJ;
    const b145juniperMistExtJ = parseJuniperMistExtJson(line); if (b145juniperMistExtJ) return b145juniperMistExtJ;
    const b145fortiApJ = parseFortiApJson(line); if (b145fortiApJ) return b145fortiApJ;

    // ── Batch 144 JSON parsers — Venafi, DigiCert, Sectigo, AppViewX, cert-manager
    const b144venafiJ = parseVenafiJsonB144(line); if (b144venafiJ) return b144venafiJ;
    const b144digiCertJ = parseDigiCertJsonB144(line); if (b144digiCertJ) return b144digiCertJ;
    const b144sectigoJ = parseSectigoJsonB144(line); if (b144sectigoJ) return b144sectigoJ;
    const b144appViewXJ = parseAppViewXJsonB144(line); if (b144appViewXJ) return b144appViewXJ;
    const b144certMgrJ = parseCertManagerJsonB144(line); if (b144certMgrJ) return b144certMgrJ;

    // ── Batch 143 JSON parsers — Viptela, VeloCloud, Prisma SD-WAN, Fortinet SD-WAN, Cato Networks
    const b143viptelaJ = parseViptelaJson(line); if (b143viptelaJ) return b143viptelaJ;
    const b143veloCloudJ = parseVeloCloudJson(line); if (b143veloCloudJ) return b143veloCloudJ;
    const b143prismaSdwanJ = parsePrismaSdwanJson(line); if (b143prismaSdwanJ) return b143prismaSdwanJ;
    const b143fortisdwanJ = parseFortisdwanJson(line); if (b143fortisdwanJ) return b143fortisdwanJ;
    const b143catoJ = parseCatoJsonB143(line); if (b143catoJ) return b143catoJ;

    // ── Batch 142 JSON parsers — Forcepoint DLP, Digital Guardian, Nightfall, Cyberhaven, BigID
    const b142forcepointDlpJ = parseForcepointDlpJson(line); if (b142forcepointDlpJ) return b142forcepointDlpJ;
    const b142digitalGuardianJ = parseDigitalGuardianJsonB142(line); if (b142digitalGuardianJ) return b142digitalGuardianJ;
    const b142nightfallJ = parseNightfallJsonB142(line); if (b142nightfallJ) return b142nightfallJ;
    const b142cybehavenJ = parseCybehavenJson(line); if (b142cybehavenJ) return b142cybehavenJ;
    const b142bigIdJ = parseBigIdJson(line); if (b142bigIdJ) return b142bigIdJ;

    // ── Batch 141 JSON parsers — DataDome, HUMAN Security, PerimeterX, Kount, Riskified
    const b141dataDomeJ = parseDataDomeJsonB141(line); if (b141dataDomeJ) return b141dataDomeJ;
    const b141humanSecurityJ = parseHumanSecurityJson(line); if (b141humanSecurityJ) return b141humanSecurityJ;
    const b141perimeterXJ = parsePerimeterXJson(line); if (b141perimeterXJ) return b141perimeterXJ;
    const b141kountJ = parseKountJson(line); if (b141kountJ) return b141kountJ;
    const b141riskifiedJ = parseRiskifiedJson(line); if (b141riskifiedJ) return b141riskifiedJ;

    // ── Batch 140 JSON parsers — Salt Security, Noname, Traceable AI, Apigee, Cequence
    const b140saltSecurityJ = parseSaltSecurityJson(line); if (b140saltSecurityJ) return b140saltSecurityJ;
    const b140nonameJ = parseNonameJson(line); if (b140nonameJ) return b140nonameJ;
    const b140traceableJ = parseTraceableJson(line); if (b140traceableJ) return b140traceableJ;
    const b140apigeeJ = parseApigeeJson(line); if (b140apigeeJ) return b140apigeeJ;
    const b140cequenceJ = parseCequenceJson(line); if (b140cequenceJ) return b140cequenceJ;

    // ── Batch 139 JSON parsers — Veeam, Cohesity, Rubrik, Commvault Extended, Zerto
    const b139veeamJ = parseVeeamJson(line); if (b139veeamJ) return b139veeamJ;
    const b139cohesityJ = parseCohesityB139Json(line); if (b139cohesityJ) return b139cohesityJ;
    const b139rubrikJ = parseRubrikJson(line); if (b139rubrikJ) return b139rubrikJ;
    const b139commvaultExtJ = parseCommvaultExtJson(line); if (b139commvaultExtJ) return b139commvaultExtJ;
    const b139zertoJ = parseZertoB139Json(line); if (b139zertoJ) return b139zertoJ;

    // ── Batch 138 JSON parsers — Checkmarx SAST, Veracode, Semgrep, GitGuardian, Snyk SAST
    const b138checkmarxSastJ = parseCheckmarxSastJson(line); if (b138checkmarxSastJ) return b138checkmarxSastJ;
    const b138veracodeJ = parseVeracodeJson(line); if (b138veracodeJ) return b138veracodeJ;
    const b138semgrepJ = parseSemgrepB138Json(line); if (b138semgrepJ) return b138semgrepJ;
    const b138gitGuardianJ = parseGitGuardianJson(line); if (b138gitGuardianJ) return b138gitGuardianJ;
    const b138snykSastJ = parseSnykSastJson(line); if (b138snykSastJ) return b138snykSastJ;

    // ── Batch 137 JSON parsers — Attivo, TrapX, Illusive, Cymmetria, CounterCraft
    const b137attivoJ = parseAttivoJson(line); if (b137attivoJ) return b137attivoJ;
    const b137trapXJ = parseTrapXJson(line); if (b137trapXJ) return b137trapXJ;
    const b137illusiveJ = parseIllusiveJson(line); if (b137illusiveJ) return b137illusiveJ;
    const b137cymmetriaJ = parseCymmetriaJson(line); if (b137cymmetriaJ) return b137cymmetriaJ;
    const b137counterCraftJ = parseCounterCraftJson(line); if (b137counterCraftJ) return b137counterCraftJ;

    // ── Batch 136 JSON parsers — HashiCorp Vault, Senhasegura, Wallix, Arcon PAM, CyberArk PTA
    const b136vaultExtJ = parseVaultExtJson(line); if (b136vaultExtJ) return b136vaultExtJ;
    const b136senhaseguaJ = parseSenhaseguaJson(line); if (b136senhaseguaJ) return b136senhaseguaJ;
    const b136wallixJ = parseWallixJson(line); if (b136wallixJ) return b136wallixJ;
    const b136arconJ = parseArconJson(line); if (b136arconJ) return b136arconJ;
    const b136cyberarkPtaJ = parseCyberarkPtaJson(line); if (b136cyberarkPtaJ) return b136cyberarkPtaJ;

    // ── Batch 135 JSON parsers — Cisco Nexus, Arista EOS, Juniper EX, HPE Aruba, Extreme Networks
    const ciscoNexusJ = parseCiscoNexusJson(obj); if (ciscoNexusJ) return ciscoNexusJ;
    const aristaEOSJ = parseAristaEOSJson(obj); if (aristaEOSJ) return aristaEOSJ;
    const juniperEXJ = parseJuniperEXJson(obj); if (juniperEXJ) return juniperEXJ;
    const hpeArubaJ = parseHPEArubaJson(obj); if (hpeArubaJ) return hpeArubaJ;
    const extremeNetworksJ = parseExtremeNetworksJson(obj); if (extremeNetworksJ) return extremeNetworksJ;

    // ── Batch 134 JSON parsers — Devo, Exabeam, LogSentinel, AT&T USM, FortiSIEM
    const devoJ = parseDevoJson(obj); if (devoJ) return devoJ;
    const exabeamJ = parseExabeamJson(obj); if (exabeamJ) return exabeamJ;
    const logSentinelJ = parseLogSentinelJson(obj); if (logSentinelJ) return logSentinelJ;
    const attUSMJ = parseATTUSMJson(obj); if (attUSMJ) return attUSMJ;
    const fortiSIEMJ = parseFortiSIEMJson(obj); if (fortiSIEMJ) return fortiSIEMJ;

    // ── Batch 133 JSON parsers — Rapid7 InsightVM, Tenable.sc, Qualys VMDR, OpenVAS, Axonius
    const rapid7InsightVMJ = parseRapid7InsightVMJson(obj); if (rapid7InsightVMJ) return rapid7InsightVMJ;
    const tenableSCJ = parseTenableSCJson(obj); if (tenableSCJ) return tenableSCJ;
    const qualysVMDRJ = parseQualysVMDRJson(obj); if (qualysVMDRJ) return qualysVMDRJ;
    const openVASJ = parseOpenVASJson(obj); if (openVASJ) return openVASJ;
    const axoniusJ = parseAxoniusJson(obj); if (axoniusJ) return axoniusJ;

    // ── Batch 132 JSON parsers — Microsoft Intune, Jamf Pro, VMware Workspace ONE, BlackBerry UEM, Ivanti MobileIron
    const microsoftIntuneJ = parseMicrosoftIntuneJson(obj); if (microsoftIntuneJ) return microsoftIntuneJ;
    const jamfProJ = parseJamfProJson(obj); if (jamfProJ) return jamfProJ;
    const vmwareWorkspaceONEJ = parseVMwareWorkspaceONEJson(obj); if (vmwareWorkspaceONEJ) return vmwareWorkspaceONEJ;
    const blackBerryUEMJ = parseBlackBerryUEMJson(obj); if (blackBerryUEMJ) return blackBerryUEMJ;
    const ivantiMobileIronJ = parseIvantiMobileIronJson(obj); if (ivantiMobileIronJ) return ivantiMobileIronJ;

    // ── Batch 131 JSON parsers — Jira SM, Zendesk, Salesforce SC, SAP SolMan, ManageEngine SD
    const jiraServiceManagementJ = parseJiraServiceManagementJson(obj); if (jiraServiceManagementJ) return jiraServiceManagementJ;
    const zendeskJ = parseZendeskJson(obj); if (zendeskJ) return zendeskJ;
    const salesforceServiceCloudJ = parseSalesforceServiceCloudJson(obj); if (salesforceServiceCloudJ) return salesforceServiceCloudJ;
    const sapSolutionManagerJ = parseSAPSolutionManagerJson(obj); if (sapSolutionManagerJ) return sapSolutionManagerJ;
    const manageEngineServiceDeskJ = parseManageEngineServiceDeskJson(obj); if (manageEngineServiceDeskJ) return manageEngineServiceDeskJ;

    // ── Batch 130 JSON parsers — Stamus, Gatewatcher, Awake, Lastline, StellarCyber
    const stamusNetworksJ = parseStamusNetworksJson(obj); if (stamusNetworksJ) return stamusNetworksJ;
    const gatewatcherJ = parseGatewatcherJson(obj); if (gatewatcherJ) return gatewatcherJ;
    const awakeSecurityJ = parseAwakeSecurityJson(obj); if (awakeSecurityJ) return awakeSecurityJ;
    const lastlineJ = parseLastlineJson(obj); if (lastlineJ) return lastlineJ;
    const stellarCyberJ = parseStellarCyberJson(obj); if (stellarCyberJ) return stellarCyberJ;

    // ── Batch 129 JSON parsers — Abnormal, Area1, Agari, IRONSCALES, Vade
    const abnormalSecurityJ = parseAbnormalSecurityJson(obj); if (abnormalSecurityJ) return abnormalSecurityJ;
    const area1EmailJ = parseArea1EmailJson(obj); if (area1EmailJ) return area1EmailJ;
    const agariEmailJ = parseAgariEmailJson(obj); if (agariEmailJ) return agariEmailJ;
    const ironscalesJ = parseIronscalesJson(obj); if (ironscalesJ) return ironscalesJ;
    const vadeSecureJ = parseVadeSecureJson(obj); if (vadeSecureJ) return vadeSecureJ;

    // ── Batch 128 JSON parsers — Netskope, ZscalerZIA, McAfeeMVISION, SymantecCloudSOC, MSDefenderCA
    const netskopeSSEJ = parseNetskopeSSEJson(obj); if (netskopeSSEJ) return netskopeSSEJ;
    const zscalerZIAJ = parseZscalerZIAJson(obj); if (zscalerZIAJ) return zscalerZIAJ;
    const mcafeeMVISIONJ = parseMcAfeeMVISIONCloudJson(obj); if (mcafeeMVISIONJ) return mcafeeMVISIONJ;
    const symantecCloudSOCJ = parseSymantecCloudSOCJson(obj); if (symantecCloudSOCJ) return symantecCloudSOCJ;
    const msDefenderCAJ = parseMSDefenderCloudAppsJson(obj); if (msDefenderCAJ) return msDefenderCAJ;

    // ── Batch 127 JSON parsers — ServiceNowGRC, MetricStream, Archer, LogicGate, OneTrust
    const serviceNowGRCJ = parseServiceNowGRCJson(obj); if (serviceNowGRCJ) return serviceNowGRCJ;
    const metricStreamJ = parseMetricStreamJson(obj); if (metricStreamJ) return metricStreamJ;
    const archerGRCJ = parseArcherGRCJson(obj); if (archerGRCJ) return archerGRCJ;
    const logicGateJ = parseLogicGateJson(obj); if (logicGateJ) return logicGateJ;
    const oneTrustJ = parseOneTrustJson(obj); if (oneTrustJ) return oneTrustJ;

    // ── Batch 126 JSON parsers — Dragos, Nozomi, Claroty, Armis, Medigate
    const dragosPlatformJ = parseDragosPlatformJson(obj); if (dragosPlatformJ) return dragosPlatformJ;
    const nozomiNetworksJ = parseNozomiNetworksJson(obj); if (nozomiNetworksJ) return nozomiNetworksJ;
    const clarotyPlatformJ = parseClarotyPlatformJson(obj); if (clarotyPlatformJ) return clarotyPlatformJ;
    const armisPlatformJ = parseArmisPlatformJson(obj); if (armisPlatformJ) return armisPlatformJ;
    const medigateHealthJ = parseMedigateHealthJson(obj); if (medigateHealthJ) return medigateHealthJ;

    // ── Batch 125 JSON parsers — Consul, Puppet, Chef, SysAid, HaloITSM
    const consulAuditJ = parseConsulAuditJson(obj); if (consulAuditJ) return consulAuditJ;
    const puppetAuditJ = parsePuppetAuditJson(obj); if (puppetAuditJ) return puppetAuditJ;
    const chefAuditJ = parseChefAuditJson(obj); if (chefAuditJ) return chefAuditJ;
    const sysAidJ = parseSysAidJson(obj); if (sysAidJ) return sysAidJ;
    const haloITSMJ = parseHaloITSMJson(obj); if (haloITSMJ) return haloITSMJ;

    // ── Batch 124 JSON parsers — Freshdesk, Intercom, Ivanti ITSM, Matrix42 + (5th: Freshdesk)
    const freshdeskJ = parseFreshdeskJson(obj); if (freshdeskJ) return freshdeskJ;
    const intercomJ = parseIntercomJson(obj); if (intercomJ) return intercomJ;
    const ivantiITSMJ = parseIvantiITSMJson(obj); if (ivantiITSMJ) return ivantiITSMJ;
    const matrix42J = parseMatrix42Json(obj); if (matrix42J) return matrix42J;

    // ── Batch 123 JSON parsers — Asterisk, FreeSWITCH, Kamailio, Twilio, Vonage
    const asteriskJ = parseAsteriskJson(obj); if (asteriskJ) return asteriskJ;
    const freeswitchJ = parseFreeSWITCHJson(obj); if (freeswitchJ) return freeswitchJ;
    const kamailioJ = parseKamailioJson(obj); if (kamailioJ) return kamailioJ;
    const twilioJ = parseTwilioJson(obj); if (twilioJ) return twilioJ;
    const vonageJ = parseVonageJson(obj); if (vonageJ) return vonageJ;

    // ── Batch 122 JSON parsers — Mattermost, Notion, Trello, Asana, HubSpot
    const mattermostJ = parseMattermostJson(obj); if (mattermostJ) return mattermostJ;
    const notionJ = parseNotionJson(obj); if (notionJ) return notionJ;
    const trelloJ = parseTrelloJson(obj); if (trelloJ) return trelloJ;
    const asanaJ = parseAsanaJson(obj); if (asanaJ) return asanaJ;
    const hubspotJ = parseHubspotJson(obj); if (hubspotJ) return hubspotJ;

    // ── Batch 121 JSON parsers — Azure Container Registry, Azure Monitor, GCP Pub/Sub, Dataflow, Spanner
    const acrJ = parseAzureContainerRegistryJson(obj); if (acrJ) return acrJ;
    const azMonitorJ = parseAzureMonitorJson(obj); if (azMonitorJ) return azMonitorJ;
    const gcpPubSubJ = parseGCPPubSubJson(obj); if (gcpPubSubJ) return gcpPubSubJ;
    const gcpDataflowJ = parseGCPDataflowJson(obj); if (gcpDataflowJ) return gcpDataflowJ;
    const gcpSpannerJ = parseGCPSpannerJson(obj); if (gcpSpannerJ) return gcpSpannerJ;

    // ── Batch 120 JSON parsers — AWS Glue, ElastiCache, SNS, SQS, Kinesis
    const awsGlueJ = parseAWSGlueJson(obj); if (awsGlueJ) return awsGlueJ;
    const awsElastiCacheJ = parseAWSElastiCacheJson(obj); if (awsElastiCacheJ) return awsElastiCacheJ;
    const awsSNSJ = parseAWSSNSJson(obj); if (awsSNSJ) return awsSNSJ;
    const awsSQSJ = parseAWSSQSJson(obj); if (awsSQSJ) return awsSQSJ;
    const awsKinesisJ = parseAWSKinesisJson(obj); if (awsKinesisJ) return awsKinesisJ;

    // ── Batch 119 JSON parsers — AWS Lambda, AWS RDS, AWS EKS, AWS Cognito, AWS Redshift
    const awsLambdaJ = parseAWSLambdaJson(obj); if (awsLambdaJ) return awsLambdaJ;
    const awsRDSJ = parseAWSRDSJson(obj); if (awsRDSJ) return awsRDSJ;
    const awsEKSJ = parseAWSEKSJson(obj); if (awsEKSJ) return awsEKSJ;
    const awsCognitoJ = parseAWSCognitoJson(obj); if (awsCognitoJ) return awsCognitoJ;
    const awsRedshiftJ = parseAWSRedshiftJson(obj); if (awsRedshiftJ) return awsRedshiftJ;

    // ── Batch 118 JSON parsers — Microsoft Teams, Azure Storage, Azure Event Hub, GCP IAM, GCP Cloud SQL
    const msTeamsJ = parseMicrosoftTeamsJson(obj); if (msTeamsJ) return msTeamsJ;
    const azureStorageJ = parseAzureStorageJson(obj); if (azureStorageJ) return azureStorageJ;
    const azureEHJ = parseAzureEventHubJson(obj); if (azureEHJ) return azureEHJ;
    const gcpIAMJ = parseGCPIAMJson(obj); if (gcpIAMJ) return gcpIAMJ;
    const gcpCloudSQLJ = parseGCPCloudSQLJson(obj); if (gcpCloudSQLJ) return gcpCloudSQLJ;

    // ── Batch 117 JSON parsers — Prisma Access, KubeArmor, Security Onion, Packetbeat, Rancher
    const prismaAccessJ = parsePrismaAccessJson(obj); if (prismaAccessJ) return prismaAccessJ;
    const kubeArmorJ = parseKubeArmorJson(obj); if (kubeArmorJ) return kubeArmorJ;
    const secOnionJ = parseSecurityOnionJson(obj); if (secOnionJ) return secOnionJ;
    const packetbeatJ = parsePacketbeatJson(obj); if (packetbeatJ) return packetbeatJ;
    const rancherJ = parseRancherJson(obj); if (rancherJ) return rancherJ;

    // ── Batch 116 JSON parsers — VMware NSX, HarfangLab, Centreon, Cylance OPTICS, Cisco Secure Endpoint
    const vmwareNSXJ = parseVMwareNSXJson(obj); if (vmwareNSXJ) return vmwareNSXJ;
    const harfangLabJ = parseHarfangLabJson(obj); if (harfangLabJ) return harfangLabJ;
    const centreonJ = parseCentreonJson(obj); if (centreonJ) return centreonJ;
    const cylanceOpticsJ = parseCylanceOPTICSJson(obj); if (cylanceOpticsJ) return cylanceOpticsJ;
    const ciscoSEJ = parseCiscoSecureEndpointJson(obj); if (ciscoSEJ) return ciscoSEJ;

    // ── Batch 115 JSON parsers — WhatsUp Gold, SevOne, Cisco Crosswork, ThousandEyes, Riverbed
    const whatsUpJ = parseWhatsUpGoldJson(obj); if (whatsUpJ) return whatsUpJ;
    const sevOneJ = parseSevOneJson(obj); if (sevOneJ) return sevOneJ;
    const crossworkJ = parseCiscoCrossworkJson(obj); if (crossworkJ) return crossworkJ;
    const thousandEyesJ = parseCiscoThousandEyesJson(obj); if (thousandEyesJ) return thousandEyesJ;
    const riverbedJ = parseRiverbedJson(obj); if (riverbedJ) return riverbedJ;

    // ── Batch 114 JSON parsers — Icinga, LogicMonitor, OpManager, NetCrunch, Observium
    const icingaJ = parseIcingaJson(obj); if (icingaJ) return icingaJ;
    const logicMonitorJ = parseLogicMonitorJson(obj); if (logicMonitorJ) return logicMonitorJ;
    const opManagerJ = parseOpManagerJson(obj); if (opManagerJ) return opManagerJ;
    const netCrunchJ = parseNetCrunchJson(obj); if (netCrunchJ) return netCrunchJ;
    const observiumJ = parseObserviumJson(obj); if (observiumJ) return observiumJ;

    // ── Batch 113 JSON parsers — SwimLane SOAR, Shuffle SOAR, D3 SOAR, AlertLogic MDR, LogPoint SIEM
    const swimLaneJ = parseSwimLaneJson(obj); if (swimLaneJ) return swimLaneJ;
    const shuffleJ = parseShuffleSOARJson(obj); if (shuffleJ) return shuffleJ;
    const d3soarJ = parseD3SOARJson(obj); if (d3soarJ) return d3soarJ;
    const alertLogicJ = parseAlertLogicJson(obj); if (alertLogicJ) return alertLogicJ;
    const logPointJ = parseLogPointJson(obj); if (logPointJ) return logPointJ;

    // ── Batch 112 JSON parsers — Featurespace ARIC, NICE Actimize, Jumio, Sumsub, DataDome
    const featurespaceJ = parseFeaturespaceJson(obj); if (featurespaceJ) return featurespaceJ;
    const actimizeJ = parseActimizeJson(obj); if (actimizeJ) return actimizeJ;
    const jumioJ = parseJumioJson(obj); if (jumioJ) return jumioJ;
    const sumsubJ = parseSumsubJson(obj); if (sumsubJ) return sumsubJ;
    const dataDomeJ = parseDataDomeJson(obj); if (dataDomeJ) return dataDomeJ;

    // ── Batch 111 JSON parsers — Medigate, Ordr, CyberX, Indegy, Zingbox
    const medigateJ = parseMedigateJson(obj); if (medigateJ) return medigateJ;
    const ordrJ = parseOrdrJson(obj); if (ordrJ) return ordrJ;
    const cyberXJ = parseCyberXJson(obj); if (cyberXJ) return cyberXJ;
    const indegyJ = parseIndegyJson(obj); if (indegyJ) return indegyJ;
    const zingboxJ = parseZingboxJson(obj); if (zingboxJ) return zingboxJ;

    // ── Batch 110 JSON parsers — FreeRADIUS, PacketFence, Cisco WLC, Microsoft NPS, Ruckus SmartZone
    const freeRadiusJ = parseFreeRADIUSJson(obj); if (freeRadiusJ) return freeRadiusJ;
    const packetFenceJ = parsePacketFenceJson(obj); if (packetFenceJ) return packetFenceJ;
    const ciscoWLCJ = parseCiscoWLCJson(obj); if (ciscoWLCJ) return ciscoWLCJ;
    const msNpsJ = parseMicrosoftNPSJson(obj); if (msNpsJ) return msNpsJ;
    const ruckusSZJ = parseRuckusSmartZoneJson(obj); if (ruckusSZJ) return ruckusSZJ;

    // ── Batch 109 JSON parsers — Notary v2/TUF, Docker Scout, Clair, Zarf, OpenSSF Scorecard
    const notaryJ = parseNotaryJson(obj); if (notaryJ) return notaryJ;
    const dockerScoutJ = parseDockerScoutJson(obj); if (dockerScoutJ) return dockerScoutJ;
    const clairJ = parseClairJson(obj); if (clairJ) return clairJ;
    const zarfJ = parseZarfJson(obj); if (zarfJ) return zarfJ;
    const scorecardJ = parseOpenSSFScorecardJson(obj); if (scorecardJ) return scorecardJ;

    // ── Batch 108 JSON parsers — Senhasegura PAM, ARCON PAM, IBM Security Verify, RSA AuthMgr, Duo
    const senhaseguraJ = parseSenhaseguraJson(obj); if (senhaseguraJ) return senhaseguraJ;
    const arconPAMJ = parseArconPAMJson(obj); if (arconPAMJ) return arconPAMJ;
    const ibmVerifyJ = parseIBMVerifyJson(obj); if (ibmVerifyJ) return ibmVerifyJ;
    const rsaAuthJ = parseRSAAuthManagerJson(obj); if (rsaAuthJ) return rsaAuthJ;
    const duoJ = parseDuoSecurityJson(obj); if (duoJ) return duoJ;

    // ── Batch 107 JSON parsers — Gravwell, OpenObserve, SigNoz, HyperDX, Better Stack
    const gravwellJ = parseGravwellJson(obj); if (gravwellJ) return gravwellJ;
    const openObserveJ = parseOpenObserveJson(obj); if (openObserveJ) return openObserveJ;
    const sigNozJ = parseSigNozJson(obj); if (sigNozJ) return sigNozJ;
    const hyperDXJ = parseHyperDXJson(obj); if (hyperDXJ) return hyperDXJ;
    const betterStackJ = parseBetterStackJson(obj); if (betterStackJ) return betterStackJ;

    // ── Batch 106 JSON parsers — Gloo Gateway, Ambassador, Kuma, Consul Connect, NGINX Plus API
    const glooJ = parseGlooGatewayJson(obj); if (glooJ) return glooJ;
    const ambassadorJ = parseAmbassadorJson(obj); if (ambassadorJ) return ambassadorJ;
    const kumaJ = parseKumaJson(obj); if (kumaJ) return kumaJ;
    const consulConnectJ = parseConsulConnectJson(obj); if (consulConnectJ) return consulConnectJ;
    const nginxPlusJ = parseNGINXPlusAPIJson(obj); if (nginxPlusJ) return nginxPlusJ;

    // ── Batch 105 JSON parsers — Cilium, Hubble, Pixie, Falco syslog JSON, Sysdig Enterprise
    const ciliumJ = parseCiliumJson(obj); if (ciliumJ) return ciliumJ;
    const hubbleJ = parseHubbleJson(obj); if (hubbleJ) return hubbleJ;
    const pixieJ = parsePixieJson(obj); if (pixieJ) return pixieJ;
    const falcoSyslogJ = parseFalcoSyslogJson(obj); if (falcoSyslogJ) return falcoSyslogJ;
    const sysdigEnterpriseJ = parseSysdigEnterpriseJson(obj); if (sysdigEnterpriseJ) return sysdigEnterpriseJ;

    // ── Batch 104 JSON parsers — Temporal, Conductor, Zeebe, Camunda BPM, Apache Camel
    const temporalJ = parseTemporalJson(obj); if (temporalJ) return temporalJ;
    const conductorJ = parseConductorJson(obj); if (conductorJ) return conductorJ;
    const zeebeJ = parseZeebeJson(obj); if (zeebeJ) return zeebeJ;
    const camundaBPMJ = parseCamundaBPMJson(obj); if (camundaBPMJ) return camundaBPMJ;
    const camelJ = parseApacheCamelJson(obj); if (camelJ) return camelJ;

    // ── Batch 103 JSON parsers — Redpanda, Apache Pulsar, NATS Server, Kafka Connect, Debezium
    const redpandaJ = parseRedpandaJson(obj); if (redpandaJ) return redpandaJ;
    const pulsarJ = parseApachePulsarJson(obj); if (pulsarJ) return pulsarJ;
    const natsJ = parseNATSServerJson(obj); if (natsJ) return natsJ;
    const kafkaConnectJ = parseKafkaConnectJson(obj); if (kafkaConnectJ) return kafkaConnectJ;
    const debeziumJ = parseDebeziumJson(obj); if (debeziumJ) return debeziumJ;

    // ── Batch 102 JSON parsers — Milvus, Meilisearch, Typesense, ClickHouse, Apache Druid
    const milvusJ = parseMilvusJson(obj); if (milvusJ) return milvusJ;
    const meilisearchJ = parseMeilisearchJson(obj); if (meilisearchJ) return meilisearchJ;
    const typesenseJ = parseTypesenseJson(obj); if (typesenseJ) return typesenseJ;
    const otIdsJ = parseOtIdsJson(obj); if (otIdsJ) return otIdsJ;
    const onvifJ = parseOnvifCameraJson(obj); if (onvifJ) return onvifJ;
    const genetecAccJ = parseGenetecAccessJson(obj); if (genetecAccJ) return genetecAccJ;
    const nutanixJ = parseNutanixAuditJson(obj); if (nutanixJ) return nutanixJ;
    const rubrikEvJ = parseRubrikEventJson(obj); if (rubrikEvJ) return rubrikEvJ;
    const cohesityAlJ = parseCohesityAlertJson(obj); if (cohesityAlJ) return cohesityAlJ;
    const powerscaleJ = parsePowerScaleJson(obj); if (powerscaleJ) return powerscaleJ;
    const commvaultEvJ = parseCommvaultEventJson(obj); if (commvaultEvJ) return commvaultEvJ;
    const mimecastTtpJ = parseMimecastTTPJson(obj); if (mimecastTtpJ) return mimecastTtpJ;
    const barracudaJ = parseBarracudaESSJson(obj); if (barracudaJ) return barracudaJ;
    const rspamdJ = parseRspamdJson(obj); if (rspamdJ) return rspamdJ;
    const dmarcJ = parseDmarcReportJson(obj); if (dmarcJ) return dmarcJ;
    const gitlabAuditJ = parseGitLabAuditJson(obj); if (gitlabAuditJ) return gitlabAuditJ;
    const bitbucketAudJ = parseBitbucketAuditJson(obj); if (bitbucketAudJ) return bitbucketAudJ;
    const workdayJ = parseWorkdayJson(obj); if (workdayJ) return workdayJ;
    const zoomWhJ = parseZoomWebhookJson(obj); if (zoomWhJ) return zoomWhJ;
    const snowAuditJ = parseServiceNowAuditJson(obj); if (snowAuditJ) return snowAuditJ;
    const jamfWhJ = parseJamfWebhookJson(obj); if (jamfWhJ) return jamfWhJ;
    const kandjiJ = parseKandjiJson(obj); if (kandjiJ) return kandjiJ;
    const chromeRepJ = parseChromeReportingJson(obj); if (chromeRepJ) return chromeRepJ;
    const argocdJ = parseArgoCDJson(obj); if (argocdJ) return argocdJ;
    const zapJ = parseZapJson(obj); if (zapJ) return zapJ;
    const keycloakEvJ = parseKeycloakEventJson(obj); if (keycloakEvJ) return keycloakEvJ;
    const perconaAuditJ = parsePerconaAuditJson(obj); if (perconaAuditJ) return perconaAuditJ;
    const clickhouseJ = parseClickHouseJson(obj); if (clickhouseJ) return clickhouseJ;
    const druidJ = parseApacheDruidJson(obj); if (druidJ) return druidJ;

    // ── Batch 101 JSON parsers — AWS Bedrock, Azure OpenAI, Google Vertex AI, Hugging Face, Cohere
    const awsBedrockJ = parseAWSBedrockJson(obj); if (awsBedrockJ) return awsBedrockJ;
    const azureOpenAIJ = parseAzureOpenAIJson(obj); if (azureOpenAIJ) return azureOpenAIJ;
    const vertexAIJ = parseVertexAIJson(obj); if (vertexAIJ) return vertexAIJ;
    const huggingFaceJ = parseHuggingFaceJson(obj); if (huggingFaceJ) return huggingFaceJ;
    const cohereJ = parseCohereJson(obj); if (cohereJ) return cohereJ;

    // ── Batch 100 JSON parsers — OpenAI API, LangSmith, Pinecone, Weaviate, Qdrant
    const openaiAPIJ = parseOpenAIAPIJson(obj); if (openaiAPIJ) return openaiAPIJ;
    const langsmithJ = parseLangSmithJson(obj); if (langsmithJ) return langsmithJ;
    const pineconeJ = parsePineconeJson(obj); if (pineconeJ) return pineconeJ;
    const weaviateJ = parseWeaviateJson(obj); if (weaviateJ) return weaviateJ;
    const qdrantJ = parseQdrantJson(obj); if (qdrantJ) return qdrantJ;

    // ── Batch 99 JSON parsers — ProxySQL, PgBouncer, CockroachDB, TiDB, ScyllaDB
    const proxysqlJ = parseProxySQLJson(obj); if (proxysqlJ) return proxysqlJ;
    const pgbouncerJ = parsePgBouncerJson(obj); if (pgbouncerJ) return pgbouncerJ;
    const cockroachdbJ = parseCockroachDBJson(obj); if (cockroachdbJ) return cockroachdbJ;
    const tidbJ = parseTiDBJson(obj); if (tidbJ) return tidbJ;
    const scylladbJ = parseScyllaDBJson(obj); if (scylladbJ) return scylladbJ;

    // ── Batch 98 JSON parsers — Pingdom, Uptime Robot, Checkly, Better Uptime, Robusta
    const pingdomJ = parsePingdomJson(obj); if (pingdomJ) return pingdomJ;
    const uptimeRobotJ = parseUptimeRobotJson(obj); if (uptimeRobotJ) return uptimeRobotJ;
    const checklyJ = parseChecklyJson(obj); if (checklyJ) return checklyJ;
    const betterUptimeJ = parseBetterUptimeJson(obj); if (betterUptimeJ) return betterUptimeJ;
    const robustaJ = parseRobustaJson(obj); if (robustaJ) return robustaJ;

    // ── Batch 97 JSON parsers — Menlo Security, Perimeter 81, Appgate SDP, Versa Networks, Akamai ETP
    const menloSecurityJ = parseMenloSecurityJson(obj); if (menloSecurityJ) return menloSecurityJ;
    const perimeter81J = parsePerimeter81Json(obj); if (perimeter81J) return perimeter81J;
    const appgateJ = parseAppgateJson(obj); if (appgateJ) return appgateJ;
    const versaNetworksJ = parseVersaNetworksJson(obj); if (versaNetworksJ) return versaNetworksJ;
    const akamaiETPJ = parseAkamaiETPJson(obj); if (akamaiETPJ) return akamaiETPJ;

    // ── Batch 96 JSON parsers — FleetDM, MobileIron, VMware Workspace ONE, IBM MaaS360, BlackBerry UEM
    const fleetdmJ = parseFleetDMJson(obj); if (fleetdmJ) return fleetdmJ;
    const mobileIronJ = parseMobileIronJson(obj); if (mobileIronJ) return mobileIronJ;
    const workspaceOneJ = parseWorkspaceONEJson(obj); if (workspaceOneJ) return workspaceOneJ;
    const maaS360J = parseMaaS360Json(obj); if (maaS360J) return maaS360J;
    const blackberryUEMJ = parseBlackBerryUEMJson(obj); if (blackberryUEMJ) return blackberryUEMJ;

    // ── Batch 95 JSON parsers — CodeQL, GitHub Advanced Security, Horusec, Gosec, Brakeman
    const codeqlJ = parseCodeQLJson(obj); if (codeqlJ) return codeqlJ;
    const ghasJ = parseGHASJson(obj); if (ghasJ) return ghasJ;
    const horusecJ = parseHorusecJson(obj); if (horusecJ) return horusecJ;
    const gosecJ = parseGosecJson(obj); if (gosecJ) return gosecJ;
    const brakemanFlatJ = parseBrakemanFlatJson(obj); if (brakemanFlatJ) return brakemanFlatJ;

    // ── Batch 94 JSON parsers — Syft SBOM, Cosign/Sigstore, In-Toto, Rekor, Chainguard Enforce
    const syftJ = parseSyftJson(obj); if (syftJ) return syftJ;
    const cosignJ = parseCosignJson(obj); if (cosignJ) return cosignJ;
    const inTotoJ = parseInTotoJson(obj); if (inTotoJ) return inTotoJ;
    const rekorJ = parseRekorJson(obj); if (rekorJ) return rekorJ;
    const chainguardEnforceJ = parseChainguardEnforceJson(obj); if (chainguardEnforceJ) return chainguardEnforceJ;

    // ── Batch 93 JSON parsers — Flux CD, Argo Rollouts, OpenShift, Rancher, Crossplane
    const fluxCDJ = parseFluxCDJson(obj); if (fluxCDJ) return fluxCDJ;
    const argoRolloutsJ = parseArgoRolloutsJson(obj); if (argoRolloutsJ) return argoRolloutsJ;
    const openShiftJ = parseOpenShiftJson(obj); if (openShiftJ) return openShiftJ;
    const rancherJB51841 = parseRancherJson(obj); if (rancherJB51841) return rancherJB51841;
    const crossplaneJ = parseCrossplaneJson(obj); if (crossplaneJ) return crossplaneJ;

    // ── Batch 92 JSON parsers — Apache Airflow, Prefect, Dagster, Kubeflow Pipelines, MLflow
    const airflowJ = parseAirflowJson(obj); if (airflowJ) return airflowJ;
    const prefectJ = parsePrefectJson(obj); if (prefectJ) return prefectJ;
    const dagsterJ = parseDagsterJson(obj); if (dagsterJ) return dagsterJ;
    const kubeflowPipelinesJ = parseKubeflowPipelinesJson(obj); if (kubeflowPipelinesJ) return kubeflowPipelinesJ;
    const mlflowJ = parseMLflowJson(obj); if (mlflowJ) return mlflowJ;

    // ── Batch 91 JSON parsers — Puppet Enterprise, SaltStack, Harness CI/CD, Spinnaker, Tekton
    const puppetEnterpriseJ = parsePuppetEnterpriseJson(obj); if (puppetEnterpriseJ) return puppetEnterpriseJ;
    const saltStackJ = parseSaltStackJson(obj); if (saltStackJ) return saltStackJ;
    const harnessCICDJ = parseHarnessCICDJson(obj); if (harnessCICDJ) return harnessCICDJ;
    const spinnakerJ = parseSpinnakerJson(obj); if (spinnakerJ) return spinnakerJ;
    const tektonJ = parseTektonJson(obj); if (tektonJ) return tektonJ;

    // ── Batch 90 JSON parsers — RSA Archer GRC, MetricStream GRC, Styra DAS OPA, Cloud Custodian, Fugue

    // RSA Archer GRC — needs record_id (ARC-*) + module + risk_rating
    const rsaArcherJ = (NG.has(7497059)||NG.has(6386275)) ? parseRSAArcherJson(obj) : null; /*lit:record_id,archer_record*/
    if (rsaArcherJ) return rsaArcherJ;

    // MetricStream GRC — needs issue_id (MS-*) + framework + control + status
    const metricStreamJB51865 = (NG.has(7169396)||NG.has(7299690)||NG.has(7827314)) ? parseMetricStreamJson(obj) : null; /*lit:metricstream_version,object_id,workflow_id*/
    if (metricStreamJB51865) return metricStreamJB51865;

    // Styra DAS / OPA — needs decision_id (SDA-*) + result (deny|allow) + policy
    const stryadasJ = (NG.has(6579555)||NG.has(7566457)) ? parseStyradasJson(obj) : null; /*lit:decision_id,styra_decision*/
    if (stryadasJ) return stryadasJ;

    // Cloud Custodian — needs policy + violation + resource
    const cloudCustodianJ = (NG.has(7368556)||NG.has(6502254)) ? parseCloudCustodianJson(obj) : null; /*lit:policy,c7n_policy*/
    if (cloudCustodianJ) return cloudCustodianJ;

    // Fugue Cloud — needs rule_id (FBP-*) + status (FAIL|PASS) + resource
    const fugueCloudJ = (NG.has(7501164)||NG.has(6714727)) ? parseFugueCloudJson(obj) : null; /*lit:rule_id,fugue_rule*/
    if (fugueCloudJ) return fugueCloudJ;

    // ── Batch 89 JSON parsers — D3 Security SOAR, Cyware SOAR, LogPoint SIEM, Randori ASM, RiskRecon ─

    // D3 Security SOAR — needs incident_id (D3-*) + playbook + action + status
    const d3SecurityJ = (NG.has(6909539)||NG.has(6566751)) ? parseD3SecurityJson(obj) : null; /*lit:incident_id,d3_incident*/
    if (d3SecurityJ) return d3SecurityJ;

    // Cyware SOAR — needs case_id (CW-*) + workflow + phase + action
    const cywareJ = (NG.has(6513011)||NG.has(6519159)) ? parseCywareJson(obj) : null; /*lit:case_id,cyware_case*/
    if (cywareJ) return cywareJ;

    // LogPoint SIEM — needs alert_id (LP-*) + rule + severity
    const logPointJB51891 = parseLogPointJson(obj);
    if (logPointJB51891) return logPointJB51891;

    // Randori ASM — needs target_id (RAN-*) + exposure + service
    const randoriJ = (NG.has(7627122)||NG.has(7496046)) ? parseRandoriJson(obj) : null; /*lit:target_id,randori_target*/
    if (randoriJ) return randoriJ;

    // RiskRecon — needs finding_id (RR-*) + issue_type + severity
    const riskReconJ = (NG.has(6711662)||NG.has(7498099)) ? parseRiskReconJson(obj) : null; /*lit:finding_id,riskrecon_finding*/
    if (riskReconJ) return riskReconJ;

    // ── Batch 88 JSON parsers — Cymulate BAS, Pentera BAS, XM Cyber, SecurityScorecard, Instana APM ─────

    // Cymulate BAS — needs assessment_id (CYM-*) + simulation_type + outcome
    const cymulateJ = (NG.has(6386547)||NG.has(6519149)) ? parseCymulateJson(obj) : null; /*lit:assessment_id,cymulate_id*/
    if (cymulateJ) return cymulateJ;

    // Pentera BAS — needs operation_id (PNT-*) + result (BYPASSED|BLOCKED) + technique
    const penteraJ = (NG.has(7303269)||NG.has(7365998)) ? parsePenteraJson(obj) : null; /*lit:operation_id,pentera_op*/
    if (penteraJ) return penteraJ;

    // XM Cyber — needs scenario_id (XMC-*) + risk + entity
    const xmCyberJ = (NG.has(7562085)||NG.has(7892323)) ? parseXMCyberJson(obj) : null; /*lit:scenario_id,xmcyber_scenario*/
    if (xmCyberJ) return xmCyberJ;

    // SecurityScorecard — needs score + grade + domain
    const securityScorecardJ = (NG.has(7562095)||NG.has(7566179)) ? parseSecurityScorecardJson(obj) : null; /*lit:score,ssc_score*/
    if (securityScorecardJ) return securityScorecardJ;

    // Instana APM — needs service + error_rate|latency_p99 + anomaly
    const instanaJ = (NG.has(7562610)||NG.has(6909555)) ? parseInstanaJson(obj) : null; /*lit:service,instana_service*/
    if (instanaJ) return instanaJ;

    // ── Batch 87 JSON parsers — Cisco Secure Email, Broadcom Email, Vade Secure, Avanan, Tessian ─────────

    // Cisco Secure Email — needs mid + verdict (MALICIOUS|SPAM) + action (DROP|QUARANTINE)
    const ciscoSecureEmailJ = (NG.has(7170404)||NG.has(6515059)) ? parseCiscoSecureEmailJson(obj) : null; /*lit:mid,cisco_esa_mid*/
    if (ciscoSecureEmailJ) return ciscoSecureEmailJ;

    // Broadcom Email — needs msg_id (SYM-*) + verdict (MALWARE|SPAM) + action
    const broadcomEmailJ = (NG.has(7172967)||NG.has(6451823)) ? parseBroadcomEmailJson(obj) : null; /*lit:msg_id,broadcom_email_id*/
    if (broadcomEmailJ) return broadcomEmailJ;

    // Vade Secure — needs message_id (VS-*) + category (Phishing|Malware) + action
    const vadeSecureJB51935 = (NG.has(7758180)||NG.has(6711660)||NG.has(7628914)) ? parseVadeSecureJson(obj) : null; /*lit:vade_version,filter_verdict,threat_category*/
    if (vadeSecureJB51935) return vadeSecureJB51935;

    // Avanan — needs event_id (AV-*) + verdict (malicious) + type (BEC|Phishing)
    const avananJ = (NG.has(6649445)||NG.has(6387297)) ? parseAvananJson(obj) : null; /*lit:event_id,avanan_event*/
    if (avananJ) return avananJ;

    // Tessian — needs event_id (TSS-*) + threat_type + risk_score
    const tessianJ = (NG.has(6649445)||NG.has(7628147)) ? parseTessianJson(obj) : null; /*lit:event_id,tessian_event*/
    if (tessianJ) return tessianJ;

    // ── Batch 86 JSON parsers — Gurucul UEBA, DTEX Systems, ObserveIT, Lumu Networks, Gigamon ThreatINSIGHT

    // Gurucul UEBA — needs threat_model + risk_score + user
    const gurucuLJ = (NG.has(7628914)||NG.has(6780274)) ? parseGurucuLJson(obj) : null; /*lit:threat_model,gurucul_model*/
    if (gurucuLJ) return gurucuLJ;

    // DTEX Systems — needs event_type + risk_level + endpoint
    const dtexJ = (NG.has(6649445)||NG.has(6583397)) ? parseDTEXJson(obj) : null; /*lit:event_type,dtex_event*/
    if (dtexJ) return dtexJ;

    // ObserveIT — needs session_id (OIT-*) + action + risk_score
    const observeITJ = (NG.has(7562611)||NG.has(7299699)) ? parseObserveITJson(obj) : null; /*lit:session_id,observeit_session*/
    if (observeITJ) return observeITJ;

    // Lumu Networks — needs incident_id (LUMU-*) + threat + src_ip
    const lumuNetworksJ = (NG.has(6909539)||NG.has(7107949)) ? parseLumuNetworksJson(obj) : null; /*lit:incident_id,lumu_incident*/
    if (lumuNetworksJ) return lumuNetworksJ;

    // Gigamon ThreatINSIGHT — needs detection_id (GIG-*) + threat_category + src_ip
    const gigamonThreatInsightJ = (NG.has(6579572)||NG.has(6777191)) ? parseGigamonThreatInsightJson(obj) : null; /*lit:detection_id,gigamon_detection*/
    if (gigamonThreatInsightJ) return gigamonThreatInsightJ;

    // ── Batch 85 JSON parsers — DataSunrise, Imperva SecureSphere DB, Oracle AVDF, McAfee DAM, SolarWinds DAM

    // DataSunrise — needs session_id (DS-*) + query_type + blocked
    const dataSunriseJ = (NG.has(7562611)||NG.has(6578548)) ? parseDataSunriseJson(obj) : null; /*lit:session_id,datasunrise_session*/
    if (dataSunriseJ) return dataSunriseJ;

    // Imperva SecureSphere DB — needs db_user + sql_verb + action (BLOCK|ALLOW|ALERT)
    const impervaSecureSphereJ = (NG.has(6578783)||NG.has(7562595)) ? parseImpervaSecureSphereJson(obj) : null; /*lit:db_user,securesphere_user*/
    if (impervaSecureSphereJ) return impervaSecureSphereJ;

    // Oracle AVDF — needs alert_name + db_user + policy
    const oracleAVDFJ = (NG.has(6384741)||NG.has(6387300)) ? parseOracleAVDFJson(obj) : null; /*lit:alert_name,avdf_alert*/
    if (oracleAVDFJ) return oracleAVDFJ;

    // McAfee DAM — needs statement_risk + db_host + sql_verb
    const mcAfeeDamJ = (NG.has(7566433)||NG.has(7168865)) ? parseMcAfeeDamJson(obj) : null; /*lit:statement_risk,mcafee_dam_risk*/
    if (mcAfeeDamJ) return mcAfeeDamJ;

    // SolarWinds DAM — needs instance + event (Permission|Login_Fail|DDL)
    const solarWindsDAMJ = (NG.has(6909555)||NG.has(7567204)) ? parseSolarWindsDAMJson(obj) : null; /*lit:instance,swdam_instance*/
    if (solarWindsDAMJ) return solarWindsDAMJ;

    // ── Batch 84 JSON parsers — Apigee, Tyk, MuleSoft, AWS API GW, Azure APIM ──────────────────────

    // Apigee — needs apiproxy + organization + status
    const apigeeGatewayJ = (NG.has(6385769)) ? parseApigeeGatewayJson(obj) : null; /*lit:apiproxy,apigee_proxy*/
    if (apigeeGatewayJ) return apigeeGatewayJ;

    // Tyk — needs api_id + org_id + status
    const tykGatewayJ = (NG.has(6385769)||NG.has(7633259)) ? parseTykGatewayJson(obj) : null; /*lit:api_id,tyk_api_id*/
    if (tykGatewayJ) return tykGatewayJ;

    // MuleSoft — needs policy + app + api_version + status
    const muleSoftGatewayJ = (NG.has(7368556)||NG.has(6385273)) ? parseMuleSoftGatewayJson(obj) : null; /*lit:policy,anypoint_policy*/
    if (muleSoftGatewayJ) return muleSoftGatewayJ;

    // AWS API Gateway — needs apiId + requestId + resourcePath + status
    const awsAPIGatewayJ = (NG.has(6385769)||NG.has(7497075)||NG.has(6387571)) ? parseAWSAPIGatewayJson(obj) : null; /*lit:apiid,restapiid,aws_apigw_id*/
    if (awsAPIGatewayJ) return awsAPIGatewayJ;

    // Azure APIM — needs service + api + operation + status
    const azureAPIManagementJ = (NG.has(7562610)||NG.has(6385769)) ? parseAzureAPIManagementJson(obj) : null; /*lit:service,apim_service*/
    if (azureAPIManagementJ) return azureAPIManagementJ;

    // ── Batch 83 JSON parsers — Imperva Cloud WAF, Barracuda WAF, DenyAll WAF, Radware AppWall, FortiWeb

    // Imperva Cloud WAF — needs site_id + attack_type + action (REQ_BLOCKED)
    const impervaCloudWAFJ = (NG.has(7563636)||NG.has(6909296)) ? parseImpervaCloudWAFJson(obj) : null; /*lit:site_id,imperva_site_id*/
    if (impervaCloudWAFJ) return impervaCloudWAFJ;

    // Barracuda WAF — needs log_type=WF + attack_detail + action (DENY|ALLOW)
    const barracudaWAFJ = (NG.has(6386804)||NG.has(6447474)) ? parseBarracudaWAFJson(obj) : null; /*lit:attack_detail,barracuda_attack*/
    if (barracudaWAFJ) return barracudaWAFJ;

    // DenyAll WAF — needs threat (SQLI|XSS|LFI) + decision (BLOCKED) + score
    const denyAllWAFJ = (NG.has(7628914)||NG.has(6579566)) ? parseDenyAllWAFJson(obj) : null; /*lit:threat,denyall_threat*/
    if (denyAllWAFJ) return denyAllWAFJ;

    // Radware AppWall — needs violation_type + action (Block|Allow) + policy
    const radwareAppWallJ = (NG.has(7760239)||NG.has(7496036)) ? parseRadwareAppWallJson(obj) : null; /*lit:violation_type,radware_violation*/
    if (radwareAppWallJ) return radwareAppWallJ;

    // FortiWeb — needs type=attack + main_type + action (Deny|Block) + policy
    const fortiWebJ = (NG.has(7168361)||NG.has(6713202)) ? parseFortiWebJson(obj) : null; /*lit:main_type,fortiweb_attack*/
    if (fortiWebJ) return fortiWebJ;

    // ── Batch 82 JSON parsers — Fastly WAF, Akamai Kona, F5 Silverline, Sucuri WAF, Reblaze ──────────

    // Fastly Next-Gen WAF — needs rule_id|fastly_waf_rule + type (sqli|xss|rce|…)
    const fastlyNGWAFJ = (NG.has(7501164)||NG.has(6709619)) ? parseFastlyNGWAFJson(obj) : null; /*lit:rule_id,fastly_waf_rule*/
    if (fastlyNGWAFJ) return fastlyNGWAFJ;

    // Akamai Kona — needs ruleId|akamai_rule_id + ruleGroup (sql|xss|traversal) + action
    const akamaiKonaJ = (NG.has(7501164)||NG.has(6384481)) ? parseAkamaiKonaJson(obj) : null; /*lit:ruleid,akamai_rule_id*/
    if (akamaiKonaJ) return akamaiKonaJ;

    // F5 Silverline — needs violation|f5_silverline_event + sig_id + policy
    const f5SilverlineJ = (NG.has(7760239)||NG.has(6698335)) ? parseF5SilverlineJson(obj) : null; /*lit:violation,f5_silverline_event*/
    if (f5SilverlineJ) return f5SilverlineJ;

    // Sucuri WAF — needs attack|sucuri_attack + domain + clientIP
    const sucuriWAFJ = (NG.has(6386804)||NG.has(7566691)) ? parseSucuriWAFJson(obj) : null; /*lit:attack,sucuri_attack*/
    if (sucuriWAFJ) return sucuriWAFJ;

    // Reblaze — needs ip|reblaze_ip + reason + action (block|allow|monitor)
    const reblazeJ = parseReblazeJson(obj);
    if (reblazeJ) return reblazeJ;

    // ── Batch 81 JSON parsers — Symantec DLP, Digital Guardian, Nightfall AI, QNAP, Synology ────────

    // Symantec DLP — needs policy_name + incident_id + action (blocked|detected) + user
    const symantecDLPJ = (NG.has(7368556)||NG.has(7567725)) ? parseSymantecDLPJson(obj) : null; /*lit:policy_name,symantec_dlp_incident*/
    if (symantecDLPJ) return symantecDLPJ;

    // Digital Guardian — needs rule_name + operation (copy|print|email) + classification
    const digitalGuardianJ = (NG.has(7501164)||NG.has(6580063)) ? parseDigitalGuardianJson(obj) : null; /*lit:rule_name,dg_rule*/
    if (digitalGuardianJ) return digitalGuardianJ;

    // Nightfall AI — needs finding_id (NF-*) + detector + confidence (VERY_LIKELY|LIKELY)
    const nightfallJ = (NG.has(7235117)||NG.has(7235943)) ? parseNightfallJson(obj) : null; /*lit:nf-,nightfall_finding*/
    if (nightfallJ) return nightfallJ;

    // QNAP NAS — needs nas_model + action (login|file|share) + result
    const qnapJ = (NG.has(7233907)||NG.has(7433825)) ? parseQNAPJson(obj) : null; /*lit:nas_model,qnap_device*/
    if (qnapJ) return qnapJ;

    // Synology NAS — needs dsm_version + action (login|file|share) + result
    const synologyJ = (NG.has(6583149)||NG.has(7567726)) ? parseSynologyJson(obj) : null; /*lit:dsm_version,synology_device*/
    if (synologyJ) return synologyJ;

    // ── Batch 80 JSON parsers — Zerto DR, Arcserve, Backup Exec, Druva inSync, Egnyte ─────────────

    // Zerto DR — needs vpg_name + event (VPG_*|rpo*) + alert_type
    const zertoJ = (NG.has(7762023)||NG.has(8021362)) ? parseZertoJson(obj) : null; /*lit:vpg_name,zerto_event*/
    if (zertoJ) return zertoJ;

    // Arcserve Backup — needs job_id + job_type (backup|restore) + status
    const arcserveJ = (NG.has(6975330)||NG.has(6386275)) ? parseArcserveJson(obj) : null; /*lit:job_id,arcserve_job_id*/
    if (arcserveJ) return arcserveJ;

    // Veritas Backup Exec — needs job_name + status (FAILED|COMPLETED|CANCELLED)
    const backupExecJ = (NG.has(6975330)||NG.has(6447459)) ? parseBackupExecJson(obj) : null; /*lit:job_name,backup_exec_job*/
    if (backupExecJ) return backupExecJ;

    // Druva inSync — needs event (BACKUP_*) + device_name|user
    const druvaJ = (NG.has(6649445)||NG.has(6447459)||NG.has(6582901)) ? parseDruvaInSyncJson(obj) : null; /*lit:event,backup,druva_event*/
    if (druvaJ) return druvaJ;

    // Egnyte — needs action (permission|download|delete|share|upload) + path + user
    const egnyteJ = (NG.has(6382452)||NG.has(6645614)) ? parseEgnyteJson(obj) : null; /*lit:action,egnyte_action*/
    if (egnyteJ) return egnyteJ;

    // ── Batch 79 JSON parsers — Cisco AnyConnect, FortiClient VPN, Check Point VPN, Citrix, ZeroTier

    // Cisco AnyConnect VPN — needs action (VPN_session_*) + client_ip|ClientAddress
    const anyConnectJ = (NG.has(6382452)||NG.has(6385273)) ? parseCiscoAnyConnectJson(obj) : null; /*lit:action,anyconnect_action*/
    if (anyConnectJ) return anyConnectJ;

    // FortiClient VPN — needs vpntype|tunnel_type (ssl|ipsec) + action + srcip
    const fortiClientVPNJ = (NG.has(7762030)||NG.has(7632238)||NG.has(6713202)) ? parseFortiClientVPNJson(obj) : null; /*lit:vpntype,tunnel_type,forticlient_vpn*/
    if (fortiClientVPNJ) return fortiClientVPNJ;

    // Check Point VPN — needs product=VPN-1 + message (IKE*) + method (IKEv2)
    const cpVPNJ = (NG.has(7369327)||NG.has(6514789)||NG.has(7762030)) ? parseCheckPointVPNJson(obj) : null; /*lit:product,checkpoint_vpn,vpn_method*/
    if (cpVPNJ) return cpVPNJ;

    // Citrix Gateway — needs vserver + action (LOGIN_PASS|LOGIN_FAIL|LOGOUT) + clientip
    const citrixGatewayJ = (NG.has(7762789)||NG.has(6515060)) ? parseCitrixGatewayJson(obj) : null; /*lit:vserver,citrix_gateway_event*/
    if (citrixGatewayJ) return citrixGatewayJ;

    // ZeroTier SDN — needs network_id + member_id + action
    const zeroTierJ = (NG.has(7234932)||NG.has(8021362)) ? parseZeroTierJson(obj) : null; /*lit:network_id,zerotier_network*/
    if (zeroTierJ) return zeroTierJ;

    // ── Batch 78 JSON parsers — Kyverno, KubeHunter, Linkerd, SPIRE, KubeScore ─────────────────────

    // Kyverno policy engine — needs policy + action (blocked|allowed) + resource object
    const kyvernoJ = (NG.has(7368556)||NG.has(7043446)) ? parseKyvernoJson(obj) : null; /*lit:policy,kyverno_policy*/
    if (kyvernoJ) return kyvernoJ;

    // KubeHunter K8s pentesting — needs vulnerability + severity + category (privilege|exposure)
    const kubeHunterJ = (NG.has(7763308)||NG.has(7042402)) ? parseKubeHunterJson(obj) : null; /*lit:vulnerability,kube_hunter_vuln*/
    if (kubeHunterJ) return kubeHunterJ;

    // Linkerd service mesh — needs direction (inbound|outbound) + tls.client_id + response_http_status_code
    const linkerdJ = (NG.has(6580594)||NG.has(7104878)) ? parseLinkerdJson(obj) : null; /*lit:direction,linkerd_proxy*/
    if (linkerdJ) return linkerdJ;

    // SPIRE SPIFFE — needs trust_domain + spiffe_id (spiffe://*) + action
    const spireJ = (NG.has(7631477)||NG.has(7565417)) ? parseSpireJson(obj) : null; /*lit:trust_domain,spiffe_id*/
    if (spireJ) return spireJ;

    // KubeScore security scoring — needs object_name + checks[] array with grade values
    const kubeScoreJ = (NG.has(7299690)||NG.has(7042402)) ? parseKubeScoreJson(obj) : null; /*lit:object_name,kube_score_name*/
    if (kubeScoreJ) return kubeScoreJ;

    // ── Batch 77 JSON parsers — Fluentd, Fluent Bit, Logstash, Telegraf, Apache NiFi ─────────────

    // Fluentd log collector — needs plugin_id + type (elasticsearch|kafka|s3) + level
    const fluentdJ = (NG.has(7367797)||NG.has(6712437)) ? parseFluentdJson(obj) : null; /*lit:plugin_id,fluentd_worker*/
    if (fluentdJ) return fluentdJ;

    // Fluent Bit log processor — needs fluent_bit_version + name + level
    const fluentBitJ = (NG.has(6712437)) ? parseFluentBitJson(obj) : null; /*lit:fluent_bit_version,fluentbit_version*/
    if (fluentBitJ) return fluentBitJ;

    // Logstash pipeline — needs logstash.version|pipeline.id + plugin.id + plugin.type
    const logstashJ = parseLogstashJson(obj);
    if (logstashJ) return logstashJ;

    // Telegraf metrics agent — needs telegraf_version + metric|measurement
    const telegrafJ = (NG.has(7628140)||NG.has(6383461)) ? parseTelegrafJson(obj) : null; /*lit:telegraf_version,agent_version*/
    if (telegrafJ) return telegrafJ;

    // Apache NiFi — needs nifiVersion|bulletinId + componentType|componentId
    const nifiJ = (NG.has(7235942)||NG.has(6452588)) ? parseApacheNiFiJson(obj) : null; /*lit:nifiversion,nifi_version,bulletinid*/
    if (nifiJ) return nifiJ;

    // ── Batch 76 JSON parsers — Cuckoo, TheHive, ANY.RUN, Hybrid Analysis, Cortex XSOAR ───────────

    // Cuckoo Sandbox — needs task_id + malscore|info.score + malfamily|verdict
    const cuckooJ = (NG.has(7627123)||NG.has(6518115)) ? parseCuckooJson(obj) : null; /*lit:task_id,cuckoo_task_id*/
    if (cuckooJ) return cuckooJ;

    // TheHive SOAR — needs id (THV-*) + severity + tlp + status
    const theHiveJ = (NG.has(7628918)||NG.has(7628901)) ? parseTheHiveJson(obj) : null; /*lit:thv-,thehive_id*/
    if (theHiveJ) return theHiveJ;

    // ANY.RUN — needs taskId (AR-*) + verdict + score
    const anyRunJ = (NG.has(6386221)||NG.has(6385273)) ? parseAnyRunJson(obj) : null; /*lit:ar-,anyrun_task_id*/
    if (anyRunJ) return anyRunJ;

    // Hybrid Analysis — needs threat_score + verdict|vx_family
    const hybridAnalysisJ = (NG.has(7628914)||NG.has(6846818)) ? parseHybridAnalysisJson(obj) : null; /*lit:threat_score,hybrid_analysis_score*/
    if (hybridAnalysisJ) return hybridAnalysisJ;

    // Cortex XSOAR — needs id (XSOAR-*) + severity + playbookId
    const cortexXSOARJ = (NG.has(7893871)) ? parseCortexXSOARJson(obj) : null; /*lit:xsoar-,xsoar_incident_id*/
    if (cortexXSOARJ) return cortexXSOARJ;

    // ── Batch 75 JSON parsers — Cowrie, OpenCanary, Glastopf, T-Pot, Vector ───────────────────────

    // Cowrie honeypot — needs eventid (cowrie.*) + src_ip + sensor
    const cowrieJ = (NG.has(6516599)) ? parseCowrieJson(obj) : null; /*lit:cowrie.*/
    if (cowrieJ) return cowrieJ;

    // Thinkst OpenCanary — needs logtype (numeric) + node_id + src_host
    const openCanaryJ = (NG.has(7237476)||NG.has(7303269)) ? parseOpenCanaryJson(obj) : null; /*lit:node_id,opencanary_sensor*/
    if (openCanaryJ) return openCanaryJ;

    // T-Pot honeypot platform — needs sensor + type (honeytrap|dionaea|heralding) + src_ip
    const tpotJ = (NG.has(7562606)||NG.has(7630959)) ? parseTPotJson(obj) : null; /*lit:sensor,tpot_sensor*/
    if (tpotJ) return tpotJ;

    // Vector pipeline — needs component_id + vector_version|component_type
    const vectorJ = (NG.has(6516589)||NG.has(7367024)) ? parseVectorPipelineJson(obj) : null; /*lit:component_id,pipeline_id*/
    if (vectorJ) return vectorJ;

    // Glastopf web honeypot — needs attack_type + sensor
    const glastopfJ = (NG.has(6386804)||NG.has(6777953)) ? parseGlastopfJson(obj) : null; /*lit:attack_type,glastopf_type*/
    if (glastopfJ) return glastopfJ;

    // ── Batch 74 JSON parsers — Red Canary, Expel, Deepwatch, ConnectWise SIEM, BlueVoyant ──────────

    // Red Canary MDR — needs id (RC-*) + headline + severity + endpoint object
    const redCanaryJ = (NG.has(7496493)||NG.has(7496543)) ? parseRedCanaryJson(obj) : null; /*lit:rc-,rc_detection_id*/
    if (redCanaryJ) return redCanaryJ;

    // Expel Managed Security — needs id (EXP-*) + status + risk_level
    const expelJ = (NG.has(6649968)) ? parseExpelJson(obj) : null; /*lit:exp-,expel_investigation_id*/
    if (expelJ) return expelJ;

    // Deepwatch MDR — needs event_id (DW-*) + threat_name + severity + tactic
    const deepwatchJ = (NG.has(6584109)||NG.has(6584159)) ? parseDeepwatchJson(obj) : null; /*lit:dw-,dw_threat*/
    if (deepwatchJ) return deepwatchJ;

    // ConnectWise SIEM (Perch) — needs id (CW-*) + indicator_type + severity + signature
    const cwSiemJ = (NG.has(6518573)||NG.has(7366002)) ? parseConnectWiseSIEMJson(obj) : null; /*lit:cw-,perch_alert_id*/
    if (cwSiemJ) return cwSiemJ;

    // BlueVoyant Cyber MDR — needs incident_id (BV-*) + type + severity + campaign
    const blueVoyantJ = (NG.has(6452781)||NG.has(6452831)) ? parseBlueVoyantJson(obj) : null; /*lit:bv-,bv_incident_id*/
    if (blueVoyantJ) return blueVoyantJ;

    // ── Batch 73 JSON parsers — Stellar Cyber, Hunters.ai, Code42 Incydr, ThreatConnect, Arctic Wolf

    // Stellar Cyber Open XDR — needs alert_id (SC-*) + xdr_kill_chain + score + tactic
    const stellarCyberJB52235 = (NG.has(7566437)||NG.has(7890034)||NG.has(7566447)) ? parseStellarCyberJson(obj) : null; /*lit:stellar_version,xdr_event_type,story_id*/
    if (stellarCyberJB52235) return stellarCyberJB52235;

    // Hunters.ai SOC Platform — needs lead_id (HNT-*) + rule + severity + entity
    const huntersJ = (NG.has(6844020)||NG.has(6845806)) ? parseHuntersJson(obj) : null; /*lit:hnt-,hunter_rule*/
    if (huntersJ) return huntersJ;

    // Code42 Incydr — needs eventId (C42-*) + type + riskScore + file.fileName
    const code42J = (NG.has(6501426)||NG.has(7498099)) ? parseCode42IncydrJson(obj) : null; /*lit:c42-,riskscore*/
    if (code42J) return code42J;

    // ThreatConnect — needs id (TC-*) + summary + rating + confidence
    const threatConnectJ = (NG.has(7627565)||NG.has(7628914)) ? parseThreatConnectJson(obj) : null; /*lit:tc-,threatassessrating*/
    if (threatConnectJ) return threatConnectJ;

    // Arctic Wolf Networks MDR — needs observation_id (AW-*) + severity + tactic
    const arcticWolfJ = (NG.has(6387501)||NG.has(7169138)) ? parseArcticWolfJson(obj) : null; /*lit:aw-,mdr_alert*/
    if (arcticWolfJ) return arcticWolfJ;

    // (Round 281) Batch 29 moved ABOVE the Batch 70-72 SIEM/ITSM alert batches:
    // several of those gates accept the generic {alertId, severity, status} shape
    // and stole Microsoft cloud-security records (MCAS et al) that these
    // SPECIFIC parsers own. Specific-vendor gates must run before generic-shape ones.
    // ── Batch 29 JSON parsers — Microsoft Cloud Security Products ──────────

    // MCAS alert JSON — needs activityId/alertId + severity + user.userName/policyId
    const mcasAlert = (NG.has(6382452)||NG.has(6384741)) ? parseMCASAlert(obj) : null; /*lit:activityid,alertid*/
    if (mcasAlert) return mcasAlert;

    // M365 Defender incident JSON — needs incidentId(number) + displayName + severity
    const m365DefenderIncident = (NG.has(6909539)||NG.has(6384741)) ? parseM365DefenderIncident(obj) : null; /*lit:incidentid,alertid*/
    if (m365DefenderIncident) return m365DefenderIncident;

    // Microsoft Purview DLP JSON — needs Operation=DlpRuleMatch + PolicyName
    const purviewDLP = parseMicrosoftPurview(obj);
    if (purviewDLP) return purviewDLP;

    // Entra ID Protection risk detection JSON — needs riskEventType + riskLevel + userPrincipalName
    const entraIDProtection = parseEntraIDProtection(obj);
    if (entraIDProtection) return entraIDProtection;

    // SharePoint Online audit JSON — needs Workload=SharePoint/OneDrive + Operation + ObjectId
    const sharePointAudit = (NG.has(7563361)||NG.has(7302757)) ? parseSharePointAudit(obj) : null; /*lit:sharepoint,onedrive*/
    if (sharePointAudit) return sharePointAudit;

    // Exchange Online Protection alert JSON — needs MessageId/NetworkMessageId + SenderAddress + ThreatName
    const eopAlert = (NG.has(7169395)||NG.has(7234932)) ? parseEOPAlert(obj) : null; /*lit:messageid,networkmessageid*/
    if (eopAlert) return eopAlert;

    // Azure Logic Apps audit JSON — needs resourceId with WORKFLOWS + operationName
    const azureLogicApps = parseAzureLogicApps(obj);
    if (azureLogicApps) return azureLogicApps;

    // Power Platform audit JSON — needs Workload=MicrosoftFlow/PowerApps + Operation + UserId
    const powerPlatformAudit = parsePowerPlatformAudit(obj);
    if (powerPlatformAudit) return powerPlatformAudit;


    // ── Batch 72 JSON parsers — Splunk ES, Defender XDR, SentinelOne, Trellix ─────────────────────

    // Splunk ES notable event — needs notable_id (SA-ThreatIntel-*) + search_name + risk_score
    const splunkESJ = parseSplunkESJson(obj);
    if (splunkESJ) return splunkESJ;

    // Microsoft Defender XDR — needs id (da*) + title + severity + mitreTechniques
    const defenderXDRJ = parseMSDefenderXDRJson(obj);
    if (defenderXDRJ) return defenderXDRJ;

    // SentinelOne — needs threatInfo.threatId (S1-THREAT-*) + threatName + confidenceLevel
    const s1J = parseSentinelOneJson(obj);
    if (s1J) return s1J;

    // Trellix (McAfee ePO) — needs event_id (TRELLIX-*) + threat_name + severity
    const trellixJ = parseTrellixJson(obj);
    if (trellixJ) return trellixJ;

    // ── Batch 71 JSON parsers — Elastic Security, QRadar, Exabeam, Securonix ─────────────────────

    // Elastic Security — needs kibana.alert.rule.name + kibana.alert.severity + risk_score
    const elasticSecJ = parseElasticSecurityJson(obj);
    if (elasticSecJ) return elasticSecJ;

    // IBM QRadar offense — needs id + magnitude + description + categories
    const qradarJ = parseIBMQRadarJson(obj);
    if (qradarJ) return qradarJ;

    // Exabeam UEBA — needs rule + user + risk_score + session_id (EXA-)
    const exabeamJB52283 = (NG.has(6649953)||NG.has(7562611)||NG.has(7498099)) ? parseExabeamJson(obj) : null; /*lit:exabeam_version,session_id,risk_score*/
    if (exabeamJB52283) return exabeamJB52283;

    // Securonix UEBA — needs threat_model + user + risk_score + spotter_id (SEC-)
    const securonixJ = parseSecuronixJson(obj);
    if (securonixJ) return securonixJ;

    // ── Batch 70 JSON parsers — ServiceNow, PagerDuty, Opsgenie ─────────────────────────────────

    // ServiceNow ITSM — needs event (IncidentCreated etc.) + incident_id (INC*) + priority
    const snowJ = parseServiceNowJson(obj);
    if (snowJ) return snowJ;

    // PagerDuty — needs event.data.id + event_type (trigger/resolve etc.) + urgency
    const pdJ = parsePagerDutyJson(obj);
    if (pdJ) return pdJ;

    // Opsgenie — needs action (Create/Acknowledge) + alert.alertId + priority (P1-P5)
    const opsgenieJ = parseOpsGenieJson(obj);
    if (opsgenieJ) return opsgenieJ;

    // ── Batch 69 JSON parsers — HashiCorp Vault, CyberArk EPM, AWS Secrets, Azure KV ────────────

    // HashiCorp Vault — needs request.operation|path + auth.display_name + time
    const vaultJ = parseHashiCorpVaultJson(obj);
    if (vaultJ) return vaultJ;

    // CyberArk EPM — needs event (Elevation*) + user + agent_id (EPM-)
    const epmJ = parseCyberArkEPMJson(obj);
    if (epmJ) return epmJ;

    // AWS Secrets Manager — needs eventName (GetSecretValue etc.) + requestParameters.secretId
    const awsSecretsJ = parseAWSSecretsManagerJson(obj);
    if (awsSecretsJ) return awsSecretsJ;

    // Azure Key Vault — needs operationName (SecretGet etc.) + properties.vaultName
    const azureKVJ = parseAzureKeyVaultJson(obj);
    if (azureKVJ) return azureKVJ;

    // ── Batch 68 JSON parsers — Cisco IOS, Arista EOS, PowerScale, ONTAP ────────────────────────

    // Cisco IOS/IOS-XE — needs facility (SEC_LOGIN/LINEPROTO etc.) + mnemonic
    const ciscoIOSJ = parseCiscoIOSJson(obj);
    if (ciscoIOSJ) return ciscoIOSJ;

    // Arista EOS — needs facility + mnemonic + arista/eos/CVP context
    const aristaEOSJB52329 = (NG.has(6647667)||NG.has(7171169)||NG.has(7764076)) ? parseAristaEOSJson(obj) : null; /*lit:eos_version,mlag_id,vxlan_vni*/
    if (aristaEOSJB52329) return aristaEOSJB52329;

    // Dell EMC PowerScale — needs audit_type + event + path=/ifs/ + client_ip
    const powerScaleJ = parseDellEMCPowerScaleJson(obj);
    if (powerScaleJ) return powerScaleJ;

    // NetApp ONTAP — needs sv_type + event + path=/vol/ + client_ip
    const ontapJ = parseNetAppONTAPJson(obj);
    if (ontapJ) return ontapJ;

    // ── Batch 67 JSON parsers — VMware vSphere, HPE Aruba ────────────────────────────────────────

    // VMware vSphere/vCenter — needs event (vim.*|UserLogged*|LoginFail*) + vm/host
    const vSphereJ = parseVMwarevSphereJson(obj);
    if (vSphereJ) return vSphereJ;

    // HPE Aruba / ClearPass — needs event (RadiusAuth*) + mac + nas_ip/ssid
    const arubaJ = (NG.has(6386293)||NG.has(6515817)||NG.has(7566185)) ? parseHPEArubaJson(obj) : null; /*lit:aruba_version,client_mac,ssid*/
    if (arubaJ) return arubaJ;

    // ── Batch 66 JSON parsers — Claroty, Dragos, Armis, NetBackup, Commvault ─────────────────────

    // Claroty ICS/OT — needs asset + zone + AlertType + protocol (OT context)
    const clarotyJ = parseClarotyJson(obj);
    if (clarotyJ) return clarotyJ;

    // Dragos ICS/OT — needs activity_group + indicator_type + confidence
    const dragosJ = parseDragosJson(obj);
    if (dragosJ) return dragosJ;

    // Veritas NetBackup — needs job_id + client + policy + status + exit_code
    const netBackupJ = parseVeritasNetBackupJson(obj);
    if (netBackupJ) return netBackupJ;

    // Commvault — needs job_id (CV-) + subclient + operation + bytes_transferred
    const commvaultJ = parseCommvaultJson(obj);
    if (commvaultJ) return commvaultJ;

    // ── Batch 65 JSON parsers — Tenable.ot, ForeScout, Shodan ────────────────────────────────────

    // Tenable.ot OT — needs asset + ip + cve + severity + vendor + protocol
    const tenableOTJ = parseTenableOTJson(obj);
    if (tenableOTJ) return tenableOTJ;

    // ForeScout NAC — needs event + mac + ip + policy + reason
    const foreScoutJ = parseForeScoutJson(obj);
    if (foreScoutJ) return foreScoutJ;

    // Shodan Alerts — needs alert_id + ip_str + port + vulns
    const shodanJ = parseShodanAlertJson(obj);
    if (shodanJ) return shodanJ;

    // ── Batch 64 JSON parsers — Zeek, RSA NetWitness ─────────────────────────────────────────────

    // Zeek conn/http/dns log — needs uid + ts (unix float) + id.orig_h + id.resp_h
    const zeekJ = parseZeekJson(obj);
    if (zeekJ) return zeekJ;

    // RSA NetWitness — needs device_class + alert_name + source_ip + score
    const rsaNWJ = parseRSANetWitnessJson(obj);
    if (rsaNWJ) return rsaNWJ;

    // ── Batch 63 JSON parsers — Kubernetes Audit, containerd, Istio, Aqua Security ──────────────

    // K8s Audit — needs kind=Event + verb + objectRef.resource + user.username
    const kubeAuditJ = parseKubeAuditJson(obj);
    if (kubeAuditJ) return kubeAuditJ;

    // containerd — needs topic starting /tasks/ or /containers/ + container id
    const containerdJ = parseContainerdJson(obj);
    if (containerdJ) return containerdJ;

    // Istio — needs response_code + method + destination_workload
    const istioJ = parseIstioJson(obj);
    if (istioJ) return istioJ;

    // Aqua Security — needs category (runtime/network/drift) + container_id + image + action
    const aquaSecJ = parseAquaSecurityJson(obj);
    if (aquaSecJ) return aquaSecJ;

    // ── Batch 62 JSON parsers — AWS S3, Azure Blob, Databricks, Snowflake, Redshift ──────────────

    // AWS S3 CloudTrail — needs eventSource=s3.amazonaws.com + eventName (GetObject etc.)
    const awsS3J = parseAWSS3Json(obj);
    if (awsS3J) return awsS3J;

    // Azure Blob Storage — needs category=StorageRead/Write/Delete + operationName (GetBlob etc.)
    const azureBlobJ = parseAzureBlobJson(obj);
    if (azureBlobJ) return azureBlobJ;

    // Databricks audit — needs workspaceId + serviceName + actionName
    const databricksJ = parseDatabricksJson(obj);
    if (databricksJ) return databricksJ;

    // Redshift audit — needs clusterIdentifier + database + username + queryType
    const redshiftJ = parseRedshiftJson(obj);
    if (redshiftJ) return redshiftJ;

    // ── Batch 61 JSON parsers — Zendesk, Confluence, Bitbucket, AWS IAM, Zoom ────────────────────

    // Zendesk — needs ticket.id + requester.email + priority + subject
    const zendeskJB52431 = (NG.has(8021358)||NG.has(7629155)||NG.has(6386547)) ? parseZendeskJson(obj) : null; /*lit:zendesk_version,ticket_id,assignee_id*/
    if (zendeskJB52431) return zendeskJB52431;

    // Confluence — needs type/eventType + author + spaceKey + page/content
    const confluenceJ = parseConfluenceJson(obj);
    if (confluenceJ) return confluenceJ;

    // Bitbucket webhook — needs event_type (repo:push etc.) + actor + repository
    const bitbucketJ = parseBitbucketJson(obj);
    if (bitbucketJ) return bitbucketJ;

    // AWS IAM — needs eventName matching IAM action pattern + userIdentity
    const awsIAMJ = parseAWSIAMJson(obj);
    if (awsIAMJ) return awsIAMJ;

    // Zoom webhook — needs event (meeting.*) + payload.object.id + payload.operator
    const zoomJ = parseZoomJson(obj);
    if (zoomJ) return zoomJ;

    // ── Batch 60 JSON parsers — Cisco ASA, FortiGate, Azure NSG Flow, GCP VPC Flow ───────────────

    // Cisco ASA — needs message_code matching ASA-X-XXXXXX pattern
    const ciscoASAJ = parseCiscoASAJson(obj);
    if (ciscoASAJ) return ciscoASAJ;

    // FortiGate — needs logid (10-digit) + devname starts FG + srcip + action
    const fortiGateJ = parseFortiGateJson(obj);
    if (fortiGateJ) return fortiGateJ;

    // Azure NSG Flow — needs category=NetworkSecurityGroupFlowEvent or nsgName + flows
    const azureNSGJ = parseAzureNSGFlowJson(obj);
    if (azureNSGJ) return azureNSGJ;

    // GCP VPC Flow — needs resource.type=gce_subnetwork + jsonPayload.connection.src_ip
    const gcpVPCJ = parseGCPVPCFlowJson(obj);
    if (gcpVPCJ) return gcpVPCJ;

    // ── Batch 59 JSON parsers — Venafi, Sectigo, DigiCert, AppViewX, cert-manager ────────────────

    // Venafi TLS Protect — needs CertificateDN + EventName + Result + RequestedBy
    const venafiJ = parseVenafiJson(obj);
    if (venafiJ) return venafiJ;

    // Sectigo CA — needs event + cn + serialNumber + validTo + template
    const sectigoJ = parseSectigoJson(obj);
    if (sectigoJ) return sectigoJ;

    // DigiCert CertCentral — needs order_id + common_name + status + product_name_id
    const digiCertJ = parseDigiCertJson(obj);
    if (digiCertJ) return digiCertJ;

    // AppViewX — needs event + certId + commonName + daysToExpiry
    const appViewXJ = parseAppViewXJson(obj);
    if (appViewXJ) return appViewXJ;

    // cert-manager k8s — needs kind=Certificate/CertificateRequest + metadata.name + spec.issuerRef
    const certMgrJ = parseCertManagerJson(obj);
    if (certMgrJ) return certMgrJ;

    // ── Batch 58 JSON parsers — Coralogix, Graylog Enterprise, Devo ──────────────────────────────

    // Coralogix — needs applicationName + subsystemName + severity + text
    const coralogixJ = parseCoralogixJson(obj);
    if (coralogixJ) return coralogixJ;

    // Graylog GELF — needs version + host + short_message + level
    const graylogJ = parseGraylogJson(obj);
    if (graylogJ) return graylogJ;

    // Devo — needs domain + table + srcIp/eventdate + score
    const devoJB52501 = (NG.has(6579574)||NG.has(7627106)||NG.has(6582125)) ? parseDevoJson(obj) : null; /*lit:devo_version,table_name,domain*/
    if (devoJB52501) return devoJB52501;

    // ── Batch 57 JSON parsers — Rapid7 InsightIDR, Carbon Black App Control, Ivanti EPMM, Jamf, Absolute ──

    // Rapid7 InsightIDR — needs event_type + asset_id/source_ip + user
    const r7IDR = parseRapid7InsightIDRJson(obj);
    if (r7IDR) return r7IDR;

    // Carbon Black App Control — needs fileName + policyName + computerName + fileState
    const cbAppCtrl = parseCarbonBlackAppControlJson(obj);
    if (cbAppCtrl) return cbAppCtrl;

    // Ivanti EPMM (MobileIron) — needs deviceId + platform + complianceState
    const ivantiEPMM = parseIvantiEPMMJson(obj);
    if (ivantiEPMM) return ivantiEPMM;

    // Jamf Pro — needs event_type + serialNumber + computerName + policyName
    const jamfJ = parseJamfJson(obj);
    if (jamfJ) return jamfJ;

    // Absolute Security — needs eventType + deviceId + freezeType/location
    const absoluteJ = parseAbsoluteSecurityJson(obj);
    if (absoluteJ) return absoluteJ;

    // ── Batch 56 JSON parsers — Tenable.sc, Qualys VMDR, ESET Endpoint, KnowBe4 ──────────────────

    // Tenable.sc — needs scanId/scanName + severity/vulnCount + ipAddress
    const tenableSC = (NG.has(7631715)||NG.has(7367797)||NG.has(7497072)) ? parseTenableSCJson(obj) : null; /*lit:tsc_version,plugin_id,repository_id*/
    if (tenableSC) return tenableSC;

    // Qualys VMDR — needs QID + Severity + IP + CVE/Status
    const qualysVMDR = (NG.has(7435617)||NG.has(7432548)||NG.has(7566690)) ? parseQualysVMDRJson(obj) : null; /*lit:qualys_version,qid,subscription_id*/
    if (qualysVMDR) return qualysVMDR;

    // ESET Endpoint — needs threat + computer + action
    const esetEP = parseEsetEndpointJson(obj);
    if (esetEP) return esetEP;

    // KnowBe4 — needs event_type + recipient_email + campaign_name/risk_score
    const kb4 = parseKnowBe4Json(obj);
    if (kb4) return kb4;

    // ── Batch 55 JSON parsers — SailPoint IdentityNow, BeyondTrust, OneIdentity, Saviynt, Entrust ──

    // SailPoint IdentityNow — needs event + identityId + entitlementName/applicationName
    const inowB55 = parseSailPointINowJson(obj);
    if (inowB55) return inowB55;

    // BeyondTrust PAM — needs session_id + username + system_name/target + session_type
    const btB55 = (NG.has(7368556)) ? parseBeyondTrustJson(obj) : null; /*lit:policy_name,policyname*/
    if (btB55) return btB55;

    // One Identity Safeguard — needs EventType + Asset + User + Account + TicketNumber
    const oneIdB55 = parseOneIdentityJson(obj);
    if (oneIdB55) return oneIdB55;

    // Saviynt IGA — needs requestType + requestor + entitlement + riskScore
    const saviyntB55 = (NG.has(7627123)||NG.has(6514034)) ? parseSaviyntJson(obj) : null; /*lit:task_type,certificationid*/
    if (saviyntB55) return saviyntB55;

    // Entrust HSM / nShield — needs operation + keyId + module includes hsm/nshield
    const entrustB55 = parseEntrustHSMJson(obj);
    if (entrustB55) return entrustB55;

    // ── Batch 54 JSON parsers — Cisco Meraki, Panorama, Checkpoint, Juniper Mist, New Relic ────────

    // Cisco Meraki event — needs type + organizationName/deviceName includes meraki + srcIp
    const merakiB54 = parseCiscoMerakiJson(obj);
    if (merakiB54) return merakiB54;

    // Palo Alto Panorama — needs type + serial + src + dst + rule + threat_id
    const panoramaB54 = parsePaloAltoPanoramaJson(obj);
    if (panoramaB54) return panoramaB54;

    // Check Point Infinity — needs product=checkpoint + action + src + dst + blade
    const checkpointB54 = parseCheckPointInfinityJson(obj);
    if (checkpointB54) return checkpointB54;

    // Juniper Mist wireless — needs type + client_mac + ssid + ap_id + site_name
    const mistB54 = parseJuniperMistJson(obj);
    if (mistB54) return mistB54;

    // New Relic alert — needs condition_name + policy_name + current_state + account_id
    const newrelicB54 = parseNewRelicSecurityJson(obj);
    if (newrelicB54) return newrelicB54;

    // Dynatrace security problem — needs displayId + title + severityLevel + impactLevel
    const dynatraceB54 = parseDynatraceSecurityJson(obj);
    if (dynatraceB54) return dynatraceB54;

    // ── Batch 53 JSON parsers — Falco, Trivy, OWASP ZAP, Semgrep, Datadog, Orca ──────────────────

    // Falco runtime security — needs rule + priority + output_fields.proc.name
    const falcoB53 = parseFalcoRuntimeJson(obj);
    if (falcoB53) return falcoB53;

    // Trivy container scan — needs ArtifactName + Results[].Vulnerabilities[] or VulnerabilityID
    const trivyB53 = parseTrivyJson(obj);
    if (trivyB53) return trivyB53;

    // OWASP ZAP DAST — needs alert + riskcode + cweid + url/instances[]
    const zapB53 = parseOWASPZAPJson(obj);
    if (zapB53) return zapB53;

    // Semgrep SAST — needs check_id + path + extra.severity + extra.message
    const semgrepB53 = (NG.has(6514789)||NG.has(7501164)) ? parseSemgrepJson(obj) : null; /*lit:check_id,rule_id*/
    if (semgrepB53) return semgrepB53;

    // Datadog Security Signal — needs type=signal + attributes.rule.name + attributes.status
    const datadogB53 = parseDatadogSecurityJson(obj);
    if (datadogB53) return datadogB53;

    // Orca Security — needs type + severity + asset_name + subject_type + rule_id
    const orcaB53 = parseOrcaSecurityJson(obj);
    if (orcaB53) return orcaB53;

    // ── Batch 52 JSON parsers — Juniper, FortiNAC, Varonis, Proofpoint TAP, Mimecast, Exabeam ─────

    // Juniper SRX/EX/QFX — needs event-tag + source-address + destination-address + product=juniper
    const juniperB52 = parseJuniperSRXJson(obj);
    if (juniperB52) return juniperB52;

    // Fortinet FortiNAC — needs macAddress + authResult + product=fortinac
    const fortiNacB52 = parseFortiNACJson(obj);
    if (fortiNacB52) return fortiNacB52;

    // Varonis DatAdvantage — needs alertName + userName + resourcePath + accessType
    const varonisB52 = (NG.has(6384741)||NG.has(7501164)) ? parseVaronisJson(obj) : null; /*lit:alert_name,rule_name*/
    if (varonisB52) return varonisB52;

    // Proofpoint TAP — needs type + threatsInfoMap[] + senderAddress + recipientAddress
    const ppTapB52 = (NG.has(7628914)||NG.has(6515809)||NG.has(7169395)) ? parseProofpointTAPJson(obj) : null; /*lit:threattype,classification,messagesdelivered,messagesblocked*/
    if (ppTapB52) return ppTapB52;

    // Mimecast email security — needs action + senderAddress + recipientAddress + threatType
    const mimecastB52 = parseMimecastJson(obj);
    if (mimecastB52) return mimecastB52;

    // Exabeam Advanced Analytics — needs riskScore + ruleId + userName + sessionId
    const exabeamB52 = (NG.has(6649953)||NG.has(7562611)||NG.has(7498099)) ? parseExabeamJson(obj) : null; /*lit:exabeam_version,session_id,risk_score*/
    if (exabeamB52) return exabeamB52;

    // ── Batch 51 JSON parsers — Okta, Ping Identity, SailPoint IIQ, CyberArk PAM, Delinea ────────

    // Okta System Log — needs eventType + actor.login + outcome.result + client.ipAddress
    const oktaB51 = parseOktaWorkforceJson(obj);
    if (oktaB51) return oktaB51;

    // Ping Identity / PingFederate — needs event.type + actorUserId + applicationId
    const pingB51 = parsePingIdentityJson(obj);
    if (pingB51) return pingB51;

    // SailPoint IdentityIQ — needs taskName + targetName + completionStatus + entitlementChanges
    const sailpointB51 = parseSailPointIIQJson(obj);
    if (sailpointB51) return sailpointB51;

    // CyberArk PAM — needs Vault + Safe + Activity + AccountName + User
    const cyberarkB51 = (NG.has(6519138)||NG.has(7364973)) ? parseCyberArkJson(obj) : null; /*lit:cyberark,pamactionid*/
    if (cyberarkB51) return cyberarkB51;

    // Delinea Secret Server — needs EventType + SecretId + SecretName + UserDisplayName
    const delineaB51 = parseDelineaJson(obj);
    if (delineaB51) return delineaB51;

    // ── Batch 50 JSON parsers — HashiCorp Vault, Prisma Cloud, F5 BIG-IP, Cisco Duo, Lacework ────

    // HashiCorp Vault audit — needs type=request|response + request.path + auth.display_name
    const vaultB50 = parseHashiCorpVaultJson(obj);
    if (vaultB50) return vaultB50;

    // Prisma Cloud alert — needs policy.name + resource.rrn + severity + status
    const prismaB50 = parsePrismaCloudJson(obj);
    if (prismaB50) return prismaB50;

    // F5 BIG-IP ASM — needs unit_hostname + attack_type + ip_client
    const f5B50 = parseF5BIGIPJson(obj);
    if (f5B50) return f5B50;

    // Cisco Duo auth log — needs result + factor + user.name + access_device.ip
    const duoB50 = parseCiscoDuoJson(obj);
    if (duoB50) return duoB50;

    // Lacework alert — needs alertId/policyId + severity + alertType
    const laceworkB50 = parseLaceworkJson(obj);
    if (laceworkB50) return laceworkB50;

    // Wiz cloud security issue — needs id + severity + resource.type + status
    const wizB50 = parseWizJson(obj);
    if (wizB50) return wizB50;

    // ── Batch 49 JSON parsers — Elastic Security, Splunk, QRadar, Imperva, Aruba, LogRhythm ─────

    // Elastic Security detection alert — needs kibana.alert.rule.name + kibana.alert.severity
    const elasticSecB49 = parseElasticSecurityJson(obj);
    if (elasticSecB49) return elasticSecB49;

    // Splunk ES Notable Event — needs search_name + severity + rule_id/risk_score
    const splunkB49 = parseSplunkNotableJson(obj);
    if (splunkB49) return splunkB49;

    // IBM QRadar offense — needs offense_id + magnitude + description + event_count
    const qradarB49 = parseQRadarJson(obj);
    if (qradarB49) return qradarB49;

    // Imperva WAF — needs attack_type + client_ip + product=imperva
    const impervaB49 = parseImpervaJson(obj);
    if (impervaB49) return impervaB49;

    // Aruba ClearPass — needs mac_address + auth_status + role_name/enforcement_profile
    const clearpassB49 = parseArubaClearPassJson(obj);
    if (clearpassB49) return clearpassB49;

    // LogRhythm SIEM alarm — needs alarmId + riskBasedPriorityMax + alarmRuleName
    const logrhythmB49 = parseLogRhythmJson(obj);
    if (logrhythmB49) return logrhythmB49;

    // ── Batch 48 JSON parsers — Sentinel, Azure Firewall, MDI, Entra ID, Netskope ────────────────

    // Microsoft Sentinel SecurityAlert/Incident — needs AlertName + WorkspaceResourceId + AlertSeverity
    const sentinelB48 = parseMSSentinelJson(obj);
    if (sentinelB48) return sentinelB48;

    // Azure Firewall Diagnostic Log — needs category=AzureFirewallNetworkRule + properties.msg
    const azfwB48 = parseAzureFirewallJson(obj);
    if (azfwB48) return azfwB48;

    // Microsoft Defender for Identity — needs alertType + product=Defender Identity + targetUser
    const mdiB48 = parseMDIJson(obj);
    if (mdiB48) return mdiB48;

    // Microsoft Entra ID sign-in log — needs userPrincipalName + ipAddress + conditionalAccessStatus
    const entraB48 = parseMSEntraIDJson(obj);
    if (entraB48) return entraB48;

    // Netskope CASB / SSE event — needs app + user + appcategory/dlp_profile
    const netskopeB48 = (NG.has(7234932)||NG.has(6385776)||NG.has(6515823)) ? parseNetskopeSSEJson(obj) : null; /*lit:netskope_version,app_session_id,cloud_app*/
    if (netskopeB48) return netskopeB48;

    // Microsoft Graph Security API alert — needs @odata.type includes microsoft.graph + vendorInformation
    const graphSecB48 = parseMicrosoftGraphSecurityJson(obj);
    if (graphSecB48) return graphSecB48;

    // Zscaler Internet Access (ZIA) JSON — needs sourcetype includes zscaler + url + login
    const ziaB48 = parseZscalerInternetAccessJson(obj);
    if (ziaB48) return ziaB48;

    // ── Batch 47 JSON parsers — Intune, Defender for Cloud, SentinelOne Ranger, Tanium, Sophos ──

    // Microsoft Intune device compliance — needs operationType + targetResources + actor.userPrincipalName
    const intuneB47 = parseMSIntuneJson(obj);
    if (intuneB47) return intuneB47;

    // Microsoft Defender for Cloud alert — needs alertType + productName includes Defender/ASC
    const mdfcB47 = parseMSDefenderForCloudJson(obj);
    if (mdfcB47) return mdfcB47;

    // SentinelOne Ranger IoT — needs deviceType + riskLevel + macAddress
    const rangerB47 = parseSentinelOneRangerJson(obj);
    if (rangerB47) return rangerB47;

    // Tanium Threat Response — needs intelId/threatName + computerName + severity
    const taniumB47 = parseTaniumThreatJson(obj);
    if (taniumB47) return taniumB47;

    // Sophos Intercept X — needs name/type includes ransomware|malware + location
    const sophosB47 = parseSophosInterceptXJson(obj);
    if (sophosB47) return sophosB47;

    // Qualys CSAM / Cloud Agent — needs QID + HostName + Severity
    const qualysB47 = parseQualysCSAMJson(obj);
    if (qualysB47) return qualysB47;

    // Tenable.io vulnerability finding — needs plugin_id + asset.hostname + severity.name
    const tenableB47 = parseTenableIOJson(obj);
    if (tenableB47) return tenableB47;

    // Rapid7 InsightVM vulnerability — needs vulnerability_id + asset.host_name + severity
    const rapid7B47 = (NG.has(6909555)||NG.has(7562081)||NG.has(7763308)) ? parseRapid7InsightVMJson(obj) : null; /*lit:insightvm_version,scan_id,vuln_id*/
    if (rapid7B47) return rapid7B47;

    // ── Batch 46 JSON parsers — Google Workspace Audit, GCP Services ────────────────────────────

    // Google Workspace Admin Audit — needs kind includes "admin#reports" + events[].type
    const gwAdminB46 = (NG.has(6382701)) ? parseGoogleWorkspaceAdminJson(obj) : null; /*lit:admin#reports,admin#audit*/
    if (gwAdminB46) return gwAdminB46;

    // Google Workspace Login Audit — needs kind + events[0].type === "login"
    const gwLoginB46 = parseGoogleWorkspaceLoginJson(obj);
    if (gwLoginB46) return gwLoginB46;

    // Google Workspace Token/OAuth Audit — needs events[0].type === "token"
    const gwTokenB46 = parseGoogleWorkspaceTokenJson(obj);
    if (gwTokenB46) return gwTokenB46;

    // GCP Cloud Run — needs protoPayload.methodName includes "cloud.run" + principalEmail
    const gcpRunB46 = parseGCPCloudRunJson(obj);
    if (gcpRunB46) return gcpRunB46;

    // GCP BigQuery — needs protoPayload.methodName includes "bigquery" + principalEmail
    const gcpBqB46 = parseGCPBigQueryJson(obj);
    if (gcpBqB46) return gcpBqB46;

    // GCP Cloud Build — needs protoPayload.methodName includes "cloudbuild" + buildId
    const gcpBuildB46 = parseGCPCloudBuildJson(obj);
    if (gcpBuildB46) return gcpBuildB46;

    // GCP Artifact Registry — needs protoPayload.methodName includes "artifactregistry"
    const gcpArB46 = parseGCPArtifactRegistryJson(obj);
    if (gcpArB46) return gcpArB46;

    // GCP BeyondCorp Enterprise — needs protoPayload.methodName includes "beyondcorp"
    const gcpBcB46 = parseGCPBeyondCorpJson(obj);
    if (gcpBcB46) return gcpBcB46;

    // ── Batch 45 JSON parsers — AWS Detective, Shield, SSM, Route53, Organizations ────────────────

    // AWS Detective JSON — needs findingType + entityArn + accountId + service/severity
    const detectiveB45 = parseAWSDetectiveJson(obj);
    if (detectiveB45) return detectiveB45;

    // AWS Shield Advanced JSON — needs AttackId + AttackVectors/AttackType + ResourceArn
    const shieldB45 = parseAWSShieldJson(obj);
    if (shieldB45) return shieldB45;

    // AWS SSM Session Manager JSON — needs sessionId/target + eventType/initiatorId
    const ssmB45 = parseAWSSSMJson(obj);
    if (ssmB45) return ssmB45;

    // AWS Route53 Resolver DNS query JSON — needs query_name + src_addr + version/vpc_id
    const route53B45 = parseAWSRoute53ResolverJson(obj);
    if (route53B45) return route53B45;

    // AWS Organizations CloudTrail JSON — needs eventSource=organizations.amazonaws.com
    const orgB45 = parseAWSOrganizationsJson(obj);
    if (orgB45) return orgB45;

    // AWS Secrets Manager CloudTrail JSON — needs eventSource=secretsmanager.amazonaws.com + secretId
    const smB45 = parseAWSSecretsManagerJson(obj);
    if (smB45) return smB45;

    // AWS CloudWatch Alarm JSON — needs AlarmName + NewStateValue + NewStateReason
    const cwAlarmB45 = parseAWSCloudWatchAlarmJson(obj);
    if (cwAlarmB45) return cwAlarmB45;

    // AWS IAM Identity Center (SSO) CloudTrail JSON — needs eventSource=sso.amazonaws.com + eventName
    const ssoB45 = parseAWSIdentityCenterJson(obj);
    if (ssoB45) return ssoB45;

    // ── Batch 44 JSON parsers — M365, Azure AD PIM, Azure Services, Exchange Online ─────────────

    // Exchange Online Unified Audit JSON — needs Operation + UserId/MailboxOwnerUPN + Exchange workload
    const exchangeB44 = parseExchangeOnlineJson(obj);
    if (exchangeB44) return exchangeB44;

    // Microsoft Teams audit JSON — needs Operation + Workload=MicrosoftTeams + UserId
    const teamsB44 = parseMSTeamsJson(obj);
    if (teamsB44) return teamsB44;

    // Azure AD PIM JSON — needs category=RoleManagement + role + initiatedBy.user
    const pimB44 = parseAzureADPIMJson(obj);
    if (pimB44) return pimB44;

    // Azure AD Identity Protection risk event JSON — needs riskEventType + userPrincipalName
    const riskB44 = parseAzureADRiskEventJson(obj);
    if (riskB44) return riskB44;

    // Azure SQL audit JSON — needs category=SQLSecurityAuditEvents + action_name + database_name
    const azSqlB44 = parseAzureSQLAuditJson(obj);
    if (azSqlB44) return azSqlB44;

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
    const sysmonB43 = parseSysmonJson(obj);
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

    // Windows security-audit JSON — the event IDs that had no JSON path at
    // all: AMSI/Defender detection, AppLocker, NTLM validation, special
    // privileges, object access, audit-policy change, group membership, WFP
    // blocks. Deliberately AFTER the parsers above, which own 4624/4625/4688/
    // 4768/4769/4103/4104, and its id set excludes theirs.
    const winAuditJson = parseWindowsSecurityAuditJson(obj);
    if (winAuditJson) return winAuditJson;

    // Palo Alto WildFire verdict — needs a WildFire shape AND a full SHA-256
    const wildfire = parseWildFireJson(obj);
    if (wildfire) return wildfire;

    // Velociraptor flow result — needs a C.<hex> ClientId AND an artifact name
    const velo = parseVelociraptorFlowJson(obj);
    if (velo) return velo;

    // ── Batch 42 JSON parsers — Deep Endpoint: CrowdStrike, Palo XDR, Trellix, Defender ──────

    // CrowdStrike Falcon Device Control JSON — needs DeviceId/USBVendorId + Policy/EventType
    const csDevCtrlB42 = parseCrowdStrikeDeviceControlJson(obj);
    if (csDevCtrlB42) return csDevCtrlB42;

    // CrowdStrike RTR JSON — needs SessionId/CommandName + OperatorName/EventType
    const csRTRB42 = parseCrowdStrikeRTRJson(obj);
    if (csRTRB42) return csRTRB42;

    // CrowdStrike OverWatch JSON — needs ActivityType/ThreatName + Hostname/TacticName
    const csOWB42 = parseCrowdStrikeOverWatchJson(obj);
    if (csOWB42) return csOWB42;

    // CrowdStrike LogScale (Next-Gen SIEM) JSON — needs #event_simpleName + ComputerName
    const csLogscaleB42 = parseCrowdStrikeLogscaleJson(obj);
    if (csLogscaleB42) return csLogscaleB42;

    // Trellix DLP JSON — needs policy_name/rule_name + event_type/severity
    const trellixDLPB42 = parseTrellixDLPJson(obj);
    if (trellixDLPB42) return trellixDLPB42;

    // Trellix ATD sandbox JSON — needs Summary.Subject.sha256 + Summary.Verdict.Severity
    const trellixATDB42 = parseTrellixATDJson(obj);
    if (trellixATDB42) return trellixATDB42;

    // Microsoft Defender MDE rich JSON — needs AlertId + Title + ComputerName/Category
    const mdeRichB42 = parseMSDefenderEndpointRich(obj);
    if (mdeRichB42) return mdeRichB42;

    // SentinelOne Deep Visibility JSON — needs event_type + process_name + agent_id/src_ip/file_path
    const s1DeepVizB42 = parseSentinelOneDeepVizJson(obj);
    if (s1DeepVizB42) return s1DeepVizB42;

    // Cortex XDR enriched alert JSON — needs alert_id + name + severity/category
    const cortexEnrichedB42 = parseCortexXDREnrichedJson(obj);
    if (cortexEnrichedB42) return cortexEnrichedB42;

    // Carbon Black Enterprise EDR JSON — needs type + process_name + device_name/username
    const cbEDRB42 = parseCarbonBlackEDRJson(obj);
    if (cbEDRB42) return cbEDRB42;

    // ── Batch 41 JSON parsers — ZTNA, IaC Security, Container Supply Chain, K8s Policy ─────

    // Twingate ZTNA JSON — needs event_type + resource + user/connector_id
    const twingateB41 = parseTwingateJson(obj);
    if (twingateB41) return twingateB41;

    // Tailscale JSON audit log — needs type + user/node + tailnet
    const tailscaleB41 = parseTailscaleJson(obj);
    if (tailscaleB41) return tailscaleB41;

    // tfsec / Trivy config JSON — needs results[].rule_id + severity + location
    const tfsecB41 = parseTfsecJson(obj);
    if (tfsecB41) return tfsecB41;

    // KICS IaC scanner JSON — needs queries[].query_name or severity_counters
    const kicsB41 = parseKICSJson(obj);
    if (kicsB41) return kicsB41;

    // Anchore Enterprise JSON — needs vulnerabilities[] + imageDigest
    const anchoreB41 = parseAnchoreJson(obj);
    if (anchoreB41) return anchoreB41;

    // JFrog Artifactory audit JSON — needs subject + action + user/repo
    const artifactoryB41 = parseJFrogArtifactoryJson(obj);
    if (artifactoryB41) return artifactoryB41;

    // Sonatype Nexus Lifecycle JSON — needs applicationId + policyName
    const sonatypeB41 = parseSonatypeLifecycleJson(obj);
    if (sonatypeB41) return sonatypeB41;

    // Skyhigh Security (MVISION Cloud) CASB JSON — needs type + service + user/policyName
    const skyhighB41 = parseSkyhighSecurityJson(obj);
    if (skyhighB41) return skyhighB41;

    // Kubeaudit K8s security JSON — needs AuditResultName + ResourceKind + ResourceName/Namespace
    const kubeauditB41 = parseKubeauditJson(obj);
    if (kubeauditB41) return kubeauditB41;

    // ── Batch 40 JSON parsers — HIDS, Runtime Security, Cloud WAF, Compliance ─────────

    // Tracee eBPF runtime security JSON — needs eventName + processName + containerId/argsNum
    const traceeB40 = (NG.has(6516590)||NG.has(6386279)) ? parseTraceeJson(obj) : null; /*lit:containerid,container_id,argsnum*/
    if (traceeB40) return traceeB40;

    // Tetragon (Cilium) eBPF runtime security JSON — needs process_exec/kprobe + node_name
    const tetragonB40 = parseTetragonJson(obj);
    if (tetragonB40) return tetragonB40;

    // Elastic Auditbeat JSON — needs event.module=auditd|file_integrity|system
    const auditbeatB40 = parseAuditbeatJson(obj);
    if (auditbeatB40) return auditbeatB40;

    // OpenSCAP JSON — needs scan-result.profile + score + hostname
    const openscapB40 = parseOpenSCAPJson(obj);
    if (openscapB40) return openscapB40;

    // Wallarm WAF JSON — needs type + clientip/ip + target/uri
    const wallarmB40 = parseWallarmJson(obj);
    if (wallarmB40) return wallarmB40;

    // Signal Sciences / Fastly NGWAF JSON — needs Type + RemoteAddr + ServerHostname
    const sigSciB40 = parseSignalSciencesJson(obj);
    if (sigSciB40) return sigSciB40;

    // Grafana OnCall JSON webhook — needs alert_uid/title + state
    const grafanaOncallB40 = parseGrafanaOnCallJson(obj);
    if (grafanaOncallB40) return grafanaOncallB40;

    // OpenSearch Security audit JSON — needs audit_category + audit_cluster_name
    const opensearchSecB40 = parseOpenSearchSecurityJson(obj);
    if (opensearchSecB40) return opensearchSecB40;

    // Thales CipherTrust Manager JSON — needs type/operation + key_id/affected_key
    const ciphertrustB40 = parseThalesCipherTrustJson(obj);
    if (ciphertrustB40) return ciphertrustB40;

    // ── Batch 39 JSON parsers — DAST/Secrets Scanners, Backup Platforms, DDoS ────────

    // Invicti (Netsparker) JSON — needs Vulnerabilities[] + Target/ScanProfile
    const invictiB39 = parseInvictiJson(obj);
    if (invictiB39) return invictiB39;

    // Nuclei JSON — needs template-id + info.severity
    const nucleiB39 = parseNucleiJson(obj);
    if (nucleiB39) return nucleiB39;

    // Bandit Python SAST JSON — needs results[] + metrics
    const banditB39 = parseBanditJson(obj);
    if (banditB39) return banditB39;

    // Brakeman Ruby SAST JSON — needs warnings[] + scan_info
    const brakemanB39 = parseBrakemanJson(obj);
    if (brakemanB39) return brakemanB39;

    // TruffleHog secrets scanner JSON — needs DetectorName
    const trufflehogB39 = parseTruffleHogJson(obj);
    if (trufflehogB39) return trufflehogB39;

    // NetScout / Arbor DDoS JSON — needs alert.id + alert.type + alert.importance/severity
    const netscoutB39 = parseNetScoutArborJson(obj);
    if (netscoutB39) return netscoutB39;

    // Acronis Cyber Protect JSON — needs event_type + status + machine_name/plan_name
    const acronisB39 = (NG.has(7367777)||NG.has(6447459)||NG.has(7627123)) ? parseAcronisJson(obj) : null; /*lit:plan_name,planname,backup_size,task_id*/
    if (acronisB39) return acronisB39;

    // Datto RMM/BCDR JSON — needs alertType + deviceName + siteName
    const dattoB39 = parseDattoJson(obj);
    if (dattoB39) return dattoB39;

    // GoSec Go SAST JSON — needs Issues[] + Stats
    const gosecB39 = parseGoSecJson(obj);
    if (gosecB39) return gosecB39;

    // ── Batch 38 JSON parsers — Cisco Secure, DNS/Email Auth, OCSF, Cloud IDS ───────

    // Cisco Stealthwatch JSON — needs alarm_type_name + severity + source_ip
    const stealthwatch = (NG.has(6384737)) ? parseCiscoStealthwatchJson(obj) : null; /*lit:alarm_type_name,alarmtypename*/
    if (stealthwatch) return stealthwatch;

    // Cisco Threat Grid JSON — needs sha256 + score + verdict
    const threatGrid = (NG.has(7563361)||NG.has(7169077)) ? parseCiscoThreatGridJson(obj) : null; /*lit:sha256,md5*/
    if (threatGrid) return threatGrid;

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
    const xforce = (NG.has(7633264)||NG.has(6386547)) ? parseIBMXForceExchangeJson(obj) : null; /*lit:type,assessment*/
    if (xforce) return xforce;

    // Snyk OSS JSON — needs vulnerabilities[] + projectName
    const snykOSS = parseSnykOSSJson(obj);
    if (snykOSS) return snykOSS;

    // AWS Security Lake OCSF JSON — needs activity_name + class_name + severity + cloud
    const secLake = (NG.has(6382452)||NG.has(6515809)) ? parseAWSSecurityLakeJson(obj) : null; /*lit:activity_name,class_name*/
    if (secLake) return secLake;

    // ── Batch 37 JSON parsers — Incident Mgmt, AIOps, Network Traffic, SAST ────────

    // OpsGenie JSON webhook — needs alert.alertId + alert.priority
    const opsgenie = parseOpsGenieJson(obj);
    if (opsgenie) return opsgenie;

    // Splunk On-Call (VictorOps) JSON — needs message_type + entity_display_name
    const victorops = (NG.has(7169395)||NG.has(6647412)) ? parseVictorOpsJson(obj) : null; /*lit:message_type,entity_id*/
    if (victorops) return victorops;

    // BigPanda AIOps incident JSON — needs incident.status + incident.id + description
    const bigpanda = parseBigPandaJson(obj);
    if (bigpanda) return bigpanda;

    // Freshservice ITSM JSON — needs ticket_id + ticket_subject
    const freshservice = parseFreshserviceJson(obj);
    if (freshservice) return freshservice;

    // BMC Helix ITSM JSON — needs Incident_Number + Priority + Summary
    const bmchelix = (NG.has(6909539)||NG.has(7497073)||NG.has(7369327)) ? parseBMCHelixJson(obj) : null; /*lit:incident_number,request_id,problem_number*/
    if (bmchelix) return bmchelix;

    // ntopng JSON alert — needs alert_type + severity + src_ip
    const ntopng = (NG.has(6384741)) ? parseNtopngJson(obj) : null; /*lit:alert_type,alert_entity*/
    if (ntopng) return ntopng;

    // Arkime/Moloch PCAP session JSON — needs srcIp + dstIp + totBytes
    const arkime = (NG.has(7565923)||NG.has(7565173)) ? parseArkimeMolochJson(obj) : null; /*lit:srcip,source*/
    if (arkime) return arkime;

    // Semgrep SAST JSON — needs check_id + severity + path
    const semgrepB37 = (NG.has(6514789)||NG.has(7501164)) ? parseSemgrepJson(obj) : null; /*lit:check_id,rule_id*/
    if (semgrepB37) return semgrepB37;

    // GitLab security scan JSON — needs category + severity + name + location
    const gitlabSecB37 = (NG.has(6513012)||NG.has(7562081)) ? parseGitLabSecurityJson(obj) : null; /*lit:category,scanner*/
    if (gitlabSecB37) return gitlabSecB37;

    // AWS DevOps Guru JSON — needs detail.insightId + insightSeverity
    const devopsGuruB37 = parseAWSDevOpsGuru(obj);
    if (devopsGuruB37) return devopsGuruB37;

    // ── Batch 36 JSON parsers — Container Security, K8s, IaC, VPN, Scanners ────────

    // Grype container vulnerability scanner JSON — needs matches[] + source.target
    const grype = parseGrype(obj);
    if (grype) return grype;

    // NeuVector container security JSON — needs category + name + severity + workload_name
    const neuVector = (NG.has(6513012)||NG.has(7233901)) ? parseNeuVectorJson(obj) : null; /*lit:category,name*/
    if (neuVector) return neuVector;

    // StackRox / ACS JSON — needs alert.policy.name + alert.deployment
    const stackRox = parseStackRoxACS(obj);
    if (stackRox) return stackRox;

    // Harbor registry JSON webhook — needs type + event_data.repository
    const harbor = (NG.has(7633264)||NG.has(6649445)) ? parseHarborRegistry(obj) : null; /*lit:type,event_type*/
    if (harbor) return harbor;

    // kube-bench CIS benchmark JSON — needs Tests[] + Totals
    const kubeBench = parseKubeBench(obj);
    if (kubeBench) return kubeBench;

    // Terrascan IaC scanner JSON — needs results.violations[] or runs[].results[]
    const terrascan = (NG.has(7497075)||NG.has(7501166)) ? parseTerrascan(obj) : null; /*lit:results,runs*/
    if (terrascan) return terrascan;

    // Kubescape k8s security JSON — needs summaryDetails or controlID + severity
    const kubescape = parseKubescape(obj);
    if (kubescape) return kubescape;

    // Nmap JSON output — needs nmaprun.host[].address + ports
    const nmap = parseNmapJson(obj);
    if (nmap) return nmap;

    // ── Batch 35 JSON parsers — CSPM/IaC, MDM, AV, Secrets Mgmt, Vuln Mgmt ───────

    // Prowler JSON — needs CheckID + Status + Severity
    const prowler = (NG.has(6514789)) ? parseProwlerJson(obj) : null; /*lit:checkid,check_id*/
    if (prowler) return prowler;

    // ScoutSuite JSON — needs rule + level + flagged_items + service
    const scoutsuite = (NG.has(7501164)||NG.has(7364980)) ? parseScoutSuite(obj) : null; /*lit:rule,path*/
    if (scoutsuite) return scoutsuite;

    // Checkov JSON — needs check_id + check_result + resource
    const checkov = (NG.has(6514789)) ? parseCheckovJson(obj) : null; /*lit:check_id,check*/
    if (checkov) return checkov;

    // Rapid7 Nexpose JSON — needs title + severity + riskScore + asset
    const nexpose = (NG.has(7498099)||NG.has(6518387)||NG.has(7562614)) ? parseNexpose(obj) : null; /*lit:riskscore,cvssscore,severity*/
    if (nexpose) return nexpose;

    // IBM MaaS360 JSON — needs device.deviceName + alertType
    const maas360 = (NG.has(6579574)) ? parseMaaS360(obj) : null; /*lit:device,devicename*/
    if (maas360) return maas360;

    // Chef InSpec JSON — needs profiles[].controls[] + statistics
    const inspec = parseChefInSpecJson(obj);
    if (inspec) return inspec;

    // Avast/AVG Business JSON — needs threatName + type + action
    const avast = (NG.has(7628914)) ? parseAvastAVGJson(obj) : null; /*lit:threatname,threat_name*/
    if (avast) return avast;

    // Webroot Business JSON — needs threat + classification + host
    const webroot = (NG.has(6579572)||NG.has(6515809)||NG.has(7169077)) ? parseWebrootJson(obj) : null; /*lit:detection_name,classification,md5*/
    if (webroot) return webroot;

    // ── Batch 34 JSON parsers — SAST/DAST, DevSecOps, Observability ─────────────

    // Checkmarx SAST JSON — needs query.name + severity + status
    const checkmarx = (NG.has(7435621)) ? parseCheckmarxJson(obj) : null; /*lit:query,queryname*/
    if (checkmarx) return checkmarx;

    // Veracode JSON — needs issue_summary + severity (numeric)
    const veracode = (NG.has(6910835)||NG.has(6712417)) ? parseVeracode(obj) : null; /*lit:issue_summary,issuesummary,flaw_details_link*/
    if (veracode) return veracode;

    // SonarQube JSON — needs rule + severity + type + component
    const sonarqube = parseSonarQube(obj);
    if (sonarqube) return sonarqube;

    // Fortify SSC JSON — needs kingdom + issueType + friority + analyzer
    const fortify = (NG.has(7039342)||NG.has(6910835)) ? parseFortifySSC(obj) : null; /*lit:kingdom,issuetype*/
    if (fortify) return fortify;

    // Contrast Security JSON — needs rule_name + severity + application.name
    const contrast = (NG.has(7501164)) ? parseContrastSecurity(obj) : null; /*lit:rule_name,rulename*/
    if (contrast) return contrast;

    // GitHub Advanced Security JSON — needs alert.rule.id + alert.state + repository
    const ghas = parseGitHubAdvancedSecurity(obj);
    if (ghas) return ghas;

    // GitGuardian JSON — needs detector_name + type + repository
    const gitguardian = (NG.has(6579572)||NG.has(7368556)) ? parseGitGuardian(obj) : null; /*lit:detector_name,policy_break_count*/
    if (gitguardian) return gitguardian;

    // Trivy scan JSON — needs Results[].Vulnerabilities[]
    const trivy = parseTrivyJson(obj);
    if (trivy) return trivy;

    // Dynatrace JSON — needs problemId + severity + title + status
    const dynatrace = (NG.has(7369327)||NG.has(6909296)||NG.has(6383206)) ? parseDynatrace(obj) : null; /*lit:problemid,impactlevel,affectedentities*/
    if (dynatrace) return dynatrace;

    // Jira webhook JSON — needs issue.key + issue.fields.summary
    const jira = (NG.has(6910835)) ? parseJiraWebhook(obj) : null; /*lit:issue*/
    if (jira) return jira;

    // Mend/WhiteSource SCA JSON — needs vulnerability.name + product.name + library
    const mend = parseMend(obj);
    if (mend) return mend;

    // ── Batch 33 JSON parsers — Email Security, PAM, Identity, Cloud Security ──

    // Proofpoint TAP JSON — needs threatType/classification + sender or messagesDelivered
    const ppTap = (NG.has(7628914)||NG.has(6515809)||NG.has(7169395)) ? parseProofpointTAPJson(obj) : null; /*lit:threattype,classification,messagesdelivered,messagesblocked*/
    if (ppTap) return ppTap;

    // BeyondTrust PM JSON — needs policy_name + session_id/status
    const beyondtrust = (NG.has(7368556)) ? parseBeyondTrustJson(obj) : null; /*lit:policy_name,policyname*/
    if (beyondtrust) return beyondtrust;

    // GCP Security Command Center JSON — needs finding.category + finding.severity
    const gcpSccB33 = parseGCPSecurityCommandCenter(obj);
    if (gcpSccB33) return gcpSccB33;

    // Ping Identity JSON — needs event.type + event.result + event.subject
    const pingId = parsePingIdentityJson(obj);
    if (pingId) return pingId;

    // OneLogin detailed JSON — needs event_type_id + user_name
    const oneloginJson = (NG.has(7697253)||NG.has(6382452)) ? parseOneLoginJson(obj) : null; /*lit:user_name,actor_user_name*/
    if (oneloginJson) return oneloginJson;

    // ── Batch 32 JSON parsers — SOAR, Threat Intelligence, Dark Web ────────

    // Siemplify / Chronicle SOAR JSON — needs caseId + severity + status + ruleName
    const siemplifyJson = (NG.has(6513011)||NG.has(6384741)) ? parseSiemplifyJson(obj) : null; /*lit:caseid,case_id,alertid*/
    if (siemplifyJson) return siemplifyJson;

    // Torq workflow JSON — needs workflow_id/workflow_name + trigger + status
    const torqJson = (NG.has(7827314)) ? parseTorqJson(obj) : null; /*lit:workflow_id,workflow_name*/
    if (torqJson) return torqJson;

    // IBM Resilient SOAR JSON — needs id(number) + name + severity_code/severity + status
    const ibmResilientJson = parseIBMResilientJson(obj);
    if (ibmResilientJson) return ibmResilientJson;

    // Flashpoint threat intel JSON — needs alert_type + sources + severity + created_at
    const flashpointJson = (NG.has(6384741)||NG.has(6909540)) ? parseFlashpointJson(obj) : null; /*lit:alert_type,indicator_type*/
    if (flashpointJson) return flashpointJson;

    // Cybersixgill dark web JSON — needs alert_name + threat_type + site + severity
    const cybersixgillJson = parseCybersixgillJson(obj);
    if (cybersixgillJson) return cybersixgillJson;

    // Anomali ThreatStream JSON — needs itype + value + confidence(number)
    const anomaliJson = (NG.has(6911097)||NG.has(6909540)) ? parseAnomaliJson(obj) : null; /*lit:itype,indicator_type*/
    if (anomaliJson) return anomaliJson;

    // ThreatQ JSON — needs type + value + score(number) + sources/attributes
    const threatQJson = parseThreatQJson(obj);
    if (threatQJson) return threatQJson;

    // ZeroFox social media threat JSON — needs alert_id(number) + entity_name + network
    const zeroFoxJson = (NG.has(6384741)) ? parseZeroFoxJson(obj) : null; /*lit:alert_id*/
    if (zeroFoxJson) return zeroFoxJson;

    // ── Batch 31 JSON parsers — IoT/OT Security, NAC, Breach Simulation ────

    // Armis API alert JSON — needs title + severity + device.name/ipAddress + category
    const armisJson = parseArmisJson(obj);
    if (armisJson) return armisJson;

    // Asimily medical IoT JSON — needs alert_type + device + severity/risk_score
    const asimilyJson = (NG.has(6384741)||NG.has(6579574)) ? parseAsimilyJson(obj) : null; /*lit:alert_type,device_class*/
    if (asimilyJson) return asimilyJson;

    // FortiNAC JSON — needs event_type/nac_event + mac/host_name + action/policy
    const fortinacJson = (NG.has(6649445)||NG.has(7233891)) ? parseFortinacJson(obj) : null; /*lit:event_type,nac_event*/
    if (fortinacJson) return fortinacJson;

    // Trellix NX JSON — needs alert_type + severity + src_ip + malware/signature
    const trellixNXJson = parseTrellixNXJson(obj);
    if (trellixNXJson) return trellixNXJson;

    // Orca Security JSON — needs type_string + state.severity + asset_id/cloud_provider
    const orcaSecurityJson = parseOrcaSecurityJson(obj);
    if (orcaSecurityJson) return orcaSecurityJson;

    // AttackIQ BAS JSON — needs scenario_name/test_name + result + technique_id
    const attackIQJson = (NG.has(7562085)||NG.has(7628147)) ? parseAttackIQJson(obj) : null; /*lit:scenario_name,test_name*/
    if (attackIQJson) return attackIQJson;

    // SafeBreach JSON — needs test_name + result + tactic/technique/attack_surface
    const safeBreachJson = parseSafeBreachJson(obj);
    if (safeBreachJson) return safeBreachJson;

    // Mandiant JSON — needs indicator/alert_type + confidence/threat_rating + id
    const mandiantJson = (NG.has(6909540)||NG.has(6384741)||NG.has(7633264)) ? parseMandiantJson(obj) : null; /*lit:indicator,alert_type,type*/
    if (mandiantJson) return mandiantJson;

    // ── Batch 30 JSON parsers — Data Governance, IGA, Asset Management ────

    // Varonis DatAlert JSON — needs alert_name/rule_name + user_name/by_user + severity
    const varonisJson = (NG.has(6384741)||NG.has(7501164)) ? parseVaronisJson(obj) : null; /*lit:alert_name,rule_name*/
    if (varonisJson) return varonisJson;

    // Netwrix Auditor JSON — needs ObjectType + Action + Who + Where
    const netwrixJson = parseNetwrixJson(obj);
    if (netwrixJson) return netwrixJson;

    // IBM Guardium JSON — needs policyName/categoryName + dbUser + serverHostname
    const ibmGuardiumJson = (NG.has(7368556)||NG.has(6513012)) ? parseIBMGuardiumJson(obj) : null; /*lit:policyname,categoryname*/
    if (ibmGuardiumJson) return ibmGuardiumJson;

    // Silverfort JSON — needs resource + risk_level + user/user_upn + action
    const silverfortJson = parseSilverfortJson(obj);
    if (silverfortJson) return silverfortJson;

    // Saviynt IGA JSON — needs task_type + username + endpoint
    const saviyntJson = (NG.has(7627123)||NG.has(6514034)) ? parseSaviyntJson(obj) : null; /*lit:task_type,certificationid*/
    if (saviyntJson) return saviyntJson;

    // Bitsight security rating JSON — needs rating/finding_type + company + severity
    const bitsightJson = (NG.has(7496052)||NG.has(6711662)) ? parseBitsightJson(obj) : null; /*lit:rating,finding_type*/
    if (bitsightJson) return bitsightJson;

    // Axonius asset management JSON — needs compliance_status/policy_name + asset_type
    const axoniusJson = (NG.has(6387823)||NG.has(6579574)||NG.has(6382689)) ? parseAxoniusJson(obj) : null; /*lit:axonius_version,device_id,adapter_name*/
    if (axoniusJson) return axoniusJson;

    // RunZero network discovery JSON — needs change_type + asset.addresses/name
    const runZeroJson = (NG.has(6514785)||NG.has(6386547)) ? parseRunZeroJson(obj) : null; /*lit:change_type,asset*/
    if (runZeroJson) return runZeroJson;

    // ── Batch 28 JSON parsers — Windows Security Event formats ──────────────

    // NXLog Windows Event JSON — needs EventID(number) + Channel/SourceName + EventData
    const nxlogWinEvent = (NG.has(6649445)) ? parseNXLogWindowsEvent(obj) : null; /*lit:eventid*/
    if (nxlogWinEvent) return nxlogWinEvent;

    // Elastic Agent / Winlogbeat ECS Windows event — needs event.code + winlog.channel + winlog.event_data
    const elasticAgentWin = parseElasticAgentWindowsEvent(obj);
    if (elasticAgentWin) return elasticAgentWin;

    // Microsoft Sentinel SecurityEvent — needs EventID(number) + Computer + Activity + Account
    const sentinelSecEvent = (NG.has(6649445)) ? parseMicrosoftSentinelSecurityEvent(obj) : null; /*lit:eventid*/
    if (sentinelSecEvent) return sentinelSecEvent;

    // Windows Defender JSON — needs ThreatName/ThreatID + ComputerName + SeverityName/ActionName
    const winDefenderJson = (NG.has(7628914)) ? parseWindowsDefenderJson(obj) : null; /*lit:threatname,threatid*/
    if (winDefenderJson) return winDefenderJson;

    // Windows RDP event JSON — needs EventID in RDP set + IpAddress/ClientAddress/SessionID
    const winRDPEvent = (NG.has(6649445)) ? parseWindowsRDPEvent(obj) : null; /*lit:eventid*/
    if (winRDPEvent) return winRDPEvent;

    // Windows Service event JSON — needs EventID in {4697,7045,7040} + ServiceName
    const winServiceEvent = (NG.has(6649445)) ? parseWindowsServiceEvent(obj) : null; /*lit:eventid*/
    if (winServiceEvent) return winServiceEvent;

    // Windows Scheduled Task event JSON — needs EventID in {4698-4702} + TaskName
    const winSchedTaskEvent = (NG.has(6649445)) ? parseWindowsScheduledTaskEvent(obj) : null; /*lit:eventid*/
    if (winSchedTaskEvent) return winSchedTaskEvent;

    // Windows GPO event JSON — needs EventID in {4819,6144,6145} + Computer
    const winGPOEvent = (NG.has(6649445)) ? parseWindowsGPOEvent(obj) : null; /*lit:eventid*/
    if (winGPOEvent) return winGPOEvent;

    // ── Batch 27 JSON parsers — More Endpoint & Email Security ──────────────

    // Harfanglab EDR JSON — needs agent_id + rule.name + rule.score/process.name
    const harfanglabJson = parseHarfanglabJson(obj);
    if (harfanglabJson) return harfanglabJson;

    // Cynet 360 JSON — needs alert_type + endpoint_name + threat_name/cynet_id
    const cynet360Json = parseCynet360Json(obj);
    if (cynet360Json) return cynet360Json;

    // Blackpoint Cyber MDR JSON — needs incident_id + threat_type + endpoint/hostname
    const blackpointCyberJson = parseBlackpointCyberJson(obj);
    if (blackpointCyberJson) return blackpointCyberJson;

    // Check Point Harmony Endpoint JSON — needs blade=Anti-Bot|Anti-Virus|Threat Emulation + protection_name
    const checkPointHarmonyJson = parseCheckPointHarmonyJson(obj);
    if (checkPointHarmonyJson) return checkPointHarmonyJson;

    // Sublime Security JSON — needs rule.name + action + message.from.email/sender
    const sublimeSecurityJson = parseSublimeSecurityJson(obj);
    if (sublimeSecurityJson) return sublimeSecurityJson;

    // Cofense Triage JSON — needs report_id + threat_type + reporter/reporter_email
    const cofenseJson = parseCofenseJson(obj);
    if (cofenseJson) return cofenseJson;

    // Ironscales JSON — needs incident_id + threat_type + mailbox/recipient
    const ironscalesJson = (NG.has(6910575)||NG.has(6909539)||NG.has(7628914)) ? parseIronscalesJson(obj) : null; /*lit:ironscales_version,incident_id,threat_verdict*/
    if (ironscalesJson) return ironscalesJson;

    // Sekoia.io XDR JSON — needs rule.uuid + rule.name + severity/status
    const sekoiaIOJson = parseSekoiaIOJson(obj);
    if (sekoiaIOJson) return sekoiaIOJson;

    // ── Batch 26 JSON parsers — Endpoint Security ────────────────────────────

    // CrowdStrike Falcon Streaming API JSON — needs metadata.eventType + event.ComputerName
    const crowdStrikeFalconJson = parseCrowdStrikeFalconJson(obj);
    if (crowdStrikeFalconJson) return crowdStrikeFalconJson;

    // CrowdStrike Spotlight JSON — needs cve.id starting with CVE- + host_info.hostname + status
    const crowdStrikeSpotlightJson = parseCrowdStrikeSpotlightJson(obj);
    if (crowdStrikeSpotlightJson) return crowdStrikeSpotlightJson;

    // CrowdStrike Identity Protection JSON — needs alertType + identity.primaryDisplayName + riskScore
    const crowdStrikeIdentityJson = (NG.has(6384741)||NG.has(6579572)) ? parseCrowdStrikeIdentityJson(obj) : null; /*lit:alerttype,detectiontype*/
    if (crowdStrikeIdentityJson) return crowdStrikeIdentityJson;

    // Cortex XDR alert JSON — needs alert_id + name + severity + endpoint_name/host_ip
    const cortexXDRJson = parseCortexXDRJson(obj);
    if (cortexXDRJson) return cortexXDRJson;

    // Trellix EDR JSON — needs ruleName + deviceName + deviceIp + severity=s1-s5
    const trellixEDRJson = (NG.has(7501164)) ? parseTrellixEDR(obj) : null; /*lit:rulename,ruleid*/
    if (trellixEDRJson) return trellixEDRJson;

    // Trellix Helix / XDR JSON — needs rule_name + event_type + severity + status
    const trellixHelixJson = parseTrellixHelixJson(obj);
    if (trellixHelixJson) return trellixHelixJson;

    // Morphisec MTD JSON — needs alert_type + host + status=blocked|detected
    const morphisecJson = parseMorphisecJson(obj);
    if (morphisecJson) return morphisecJson;

    // Velociraptor DFIR JSON — needs client_id starting with C. + flow_id + artifact
    const velociraptorJson = parseVelociraptorJson(obj);
    if (velociraptorJson) return velociraptorJson;

    // ── Batch 25 JSON parsers ────────────────────────────────────────────────

    // GCP Cloud Armor JSON — needs jsonPayload.securityPolicy + outcomeReason
    const gcpCloudArmorJson = (NG.has(6976367)) ? parseGCPCloudArmorJson(obj) : null; /*lit:jsonpayload*/
    if (gcpCloudArmorJson) return gcpCloudArmorJson;

    // MongoDB Atlas audit JSON — needs atype + param.user + param.db + ts.$date
    const mongoAtlasJson = parseMongoDBAtlasJson(obj);
    if (mongoAtlasJson) return mongoAtlasJson;

    // MySQL Enterprise Audit JSON — needs class=connection|query + event + account.user
    const mysqlAuditJson = parseMySQLAuditJson(obj);
    if (mysqlAuditJson) return mysqlAuditJson;

    // PostgreSQL pgAudit JSON — needs type=SESSION|OBJECT + subtype + role
    const pgAuditJson = parsePostgreSQLAuditJson(obj);
    if (pgAuditJson) return pgAuditJson;

    // GCP Cloud Run request JSON — needs resource.type=cloud_run_revision + httpRequest.status
    const gcpCloudRunJson = parseGCPCloudRun(obj);
    if (gcpCloudRunJson) return gcpCloudRunJson;

    // MSSQL Extended Events JSON — needs name=sql_statement|login_failed + server_principal_name
    const mssqlExtEventsJson = parseMSSQLExtEventsJson(obj);
    if (mssqlExtEventsJson) return mssqlExtEventsJson;

    // Grafana Loki push batch JSON — needs streams[].stream.job + streams[].values[]
    const lokiJson = parseGrafanaLokiJson(obj);
    if (lokiJson) return lokiJson;

    // OpenTelemetry span JSON (OTLP) — needs resourceSpans[].scopeSpans[].spans[]
    const otelJson = parseOpenTelemetryJson(obj);
    if (otelJson) return otelJson;

    // ── Batch 24 JSON parsers ────────────────────────────────────────────────

    // Kaspersky KSC/KES event JSON — needs computer + event + detectionResult
    const kasperskyJson = parseKasperskyJson(obj);
    if (kasperskyJson) return kasperskyJson;

    // AWS Macie finding JSON — needs type starting with SensitiveData: + severity.description
    const awsMacieJson = parseAWSMacieJson(obj);
    if (awsMacieJson) return awsMacieJson;

    // AWS Inspector v2 finding JSON — needs findingArn + type=PACKAGE_VULNERABILITY + severity
    const awsInspectorJson = parseAWSInspectorJson(obj);
    if (awsInspectorJson) return awsInspectorJson;

    // AWS Network Firewall alert JSON — needs firewall_name + event.alert.action
    const awsNFWJson = parseAWSNetworkFirewallJson(obj);
    if (awsNFWJson) return awsNFWJson;

    // Azure Key Vault diagnostic JSON — needs operationName=SecretGet|KeyCreate + resultType
    const azureKVJson = parseAzureKeyVaultJson(obj);
    if (azureKVJson) return azureKVJson;

    // Azure Front Door WAF JSON — needs properties.clientIp + properties.action=Block|Log
    const azureFDJson = parseAzureFrontDoorJson(obj);
    if (azureFDJson) return azureFDJson;

    // Cisco FMC event JSON — needs eventType=Intrusion|Connection|Malware + srcIp
    const ciscoFMCJson = parseCiscoFMCJson(obj);
    if (ciscoFMCJson) return ciscoFMCJson;

    // CloudFront real-time log JSON — needs c-ip + cs-method + cs-host + sc-status
    const cloudFrontJson = parseCloudFrontJson(obj);
    if (cloudFrontJson) return cloudFrontJson;

    // ── Batch 23 JSON parsers ────────────────────────────────────────────────

    // AlgoSec firewall change analysis — needs changeRequestId + deviceName + riskLevel
    const algoSec = (NG.has(6514785)||NG.has(7497073)) ? parseAlgoSec(obj) : null; /*lit:changerequestid,requestid*/
    if (algoSec) return algoSec;

    // FireMon Security Intelligence rule analysis — needs ruleId + device + risk/violations
    const fireMon = parseFireMon(obj);
    if (fireMon) return fireMon;

    // Rapid7 InsightVM / Nexpose scan result — needs type=site-scan + vulnerabilities.critical
    const insightVM = (NG.has(7763308)) ? parseInsightVM(obj) : null; /*lit:vulnerabilities*/
    if (insightVM) return insightVM;

    // OpenStack Keystone CADF audit — needs typeURI containing cloud/audit + action + outcome
    const osKeystoneJson = parseOpenStackKeystoneJson(obj);
    if (osKeystoneJson) return osKeystoneJson;

    // Proxmox VE task JSON — needs upid starting with UPID: + type + status
    const proxmoxJson = parseProxmoxJson(obj);
    if (proxmoxJson) return proxmoxJson;

    // VMware vCenter event JSON — needs event_type ending in Event + userName + vm.name
    const vCenterJson = parseVMwarevCenter(obj);
    if (vCenterJson) return vCenterJson;

    // Cohesity DataProtect alert JSON — needs alertType + severity=kCritical|kWarning + alertState
    const cohesityJson = parseCohesityJson(obj);
    if (cohesityJson) return cohesityJson;

    // Nessus / Tenable.io scan summary JSON — needs scan_id + hosts[] + critical/high vuln counts
    const nessusScanJson = parseNessusScanJson(obj);
    if (nessusScanJson) return nessusScanJson;

    // ── Batch 22 JSON parsers ────────────────────────────────────────────────

    // Check Point CloudGuard/Harmony alert — needs blade + verdict=Malicious|Suspicious
    const cpCloudGuard = parseCheckPointCloudGuard(obj);
    if (cpCloudGuard) return cpCloudGuard;

    // Sophos Intercept X / EDR alert — needs endpoint_id + type starting with Event::Endpoint
    const sophosInterceptX = parseSophosInterceptX(obj);
    if (sophosInterceptX) return sophosInterceptX;

    // Winlogbeat / ECS Windows event — needs winlog.event_id + winlog.channel
    const winlogbeat = (NG.has(7825774)) ? parseWinlogbeat(obj) : null; /*lit:winlog*/
    if (winlogbeat) return winlogbeat;

    // Shodan host data — needs ip_str + ports[] (Array)
    const shodanHost = parseShodanHost(obj);
    if (shodanHost) return shodanHost;

    // Censys host data — needs ip + services[].port + services[].service_name
    const censysHost = parseCensysHost(obj);
    if (censysHost) return censysHost;

    // Pulsedive threat intel — needs indicator + type=ip|domain|url + risk level
    const pulsedive = parsePulsedive(obj);
    if (pulsedive) return pulsedive;

    // FortiSIEM incident JSON — needs incidentId + ruleName + status=active|cleared
    const fortiSIEMJson = (NG.has(6713202)||NG.has(6909539)||NG.has(7366755)) ? parseFortiSIEMJson(obj) : null; /*lit:fortisiem_version,incident_id,phcustid*/
    if (fortiSIEMJson) return fortiSIEMJson;

    // Microsoft Defender for Endpoint alert — needs machineId + computerDnsName + severity
    const msDefenderEP = parseMSDefenderEndpoint(obj);
    if (msDefenderEP) return msDefenderEP;

    // ── Batch 21 JSON parsers ────────────────────────────────────────────────

    // AbuseIPDB IP check — needs data.ipAddress + data.abuseConfidenceScore
    const abuseIPDB = parseAbuseIPDB(obj);
    if (abuseIPDB) return abuseIPDB;

    // GreyNoise IP context — needs ip + noise + classification
    const greyNoise = parseGreyNoise(obj);
    if (greyNoise) return greyNoise;

    // VirusTotal file/URL report — needs data.attributes.last_analysis_stats + data.type
    const virusTotal = (NG.has(6578548)) ? parseVirusTotal(obj) : null; /*lit:data*/
    if (virusTotal) return virusTotal;

    // AlienVault OTX pulse indicator — needs indicator + type + pulse_info.count
    const alienVaultOTX = parseAlienVaultOTX(obj);
    if (alienVaultOTX) return alienVaultOTX;

    // Oracle Cloud OCI audit event JSON — needs eventType starting with com.oraclecloud
    const ociAuditJson = parseOCIAuditJson(obj);
    if (ociAuditJson) return ociAuditJson;

    // Tencent Cloud CloudAudit event JSON — needs EventName + SourceIPAddress + ActionType
    const tencentCloudJson = parseTencentCloudJson(obj);
    if (tencentCloudJson) return tencentCloudJson;

    // IBM Cloud Activity Tracker event JSON — needs action + outcome + initiator.id + target.id
    const ibmCloudJson = parseIBMCloudJson(obj);
    if (ibmCloudJson) return ibmCloudJson;

    // Lookout Mobile Security alert JSON — needs deviceId + threat.name + platform=iOS|Android
    const lookout = parseLookout(obj);
    if (lookout) return lookout;

    // ── Batch 20 JSON parsers ────────────────────────────────────────────────

    // JFrog Xray vulnerability JSON — needs issues[].severity + artifacts[]
    const jfrogXrayJson = parseJFrogXrayJson(obj);
    if (jfrogXrayJson) return jfrogXrayJson;

    // Sonatype Nexus IQ policy violation JSON — needs applicationId + policyName + threatLevel(number)
    const sonatypeNexusJson = parseSonatypeNexusJson(obj);
    if (sonatypeNexusJson) return sonatypeNexusJson;

    // ── Batch 19 JSON parsers ────────────────────────────────────────────────

    // Zabbix alert — needs triggerName + hostName + severity
    const zabbixJson = parseZabbixJson(obj);
    if (zabbixJson) return zabbixJson;

    // Nagios/Icinga monitoring — needs state + host + message + type=SERVICE|HOST
    const nagiosJson = parseNagiosJson(obj);
    if (nagiosJson) return nagiosJson;

    // AWS Security Hub finding — needs SchemaVersion=2018-10-08 + Id + Severity
    const awsShFinding = parseAWSSecurityHubFinding(obj);
    if (awsShFinding) return awsShFinding;

    // Azure Defender for Cloud alert — needs AlertType + AlertName + CompromisedEntity
    const azureDefCloud = parseAzureDefenderCloud(obj);
    if (azureDefCloud) return azureDefCloud;

    // GCP Security Command Center finding — needs category + severity + resourceName + findings/ in name
    const gcpSccFinding = parseGCPSCCFinding(obj);
    if (gcpSccFinding) return gcpSccFinding;

    // DigitalOcean audit event — needs actor.name + action.type + action.resource_type
    const digitalOcean = (NG.has(6382452)) ? parseDigitalOcean(obj) : null; /*lit:actor*/
    if (digitalOcean) return digitalOcean;

    // Linode/Akamai Cloud audit event — needs action + created + username + entity.type
    const linode = parseLinode(obj);
    if (linode) return linode;

    // Sumo Logic infrastructure alert — needs alertType + monitorType (excludes signalId/ruleId)
    const sumoInfra = parseSumoInfra(obj);
    if (sumoInfra) return sumoInfra;

    // ── Batch 18 JSON parsers ────────────────────────────────────────────────

    // SentinelOne EDR alert JSON — needs threatInfo.threatName + agentRealtimeInfo
    const s1Json = parseSentinelOneJson(obj);
    if (s1Json) return s1Json;

    // Qualys VMDR JSON — needs QID + SEVERITY(number) + IP
    const qualysJson = parseQualysJson(obj);
    if (qualysJson) return qualysJson;

    // Cisco Talos TI — needs indicator + type=domain|ip|url + threat_type
    const talos = parseCiscoTalos(obj);
    if (talos) return talos;

    // OpenCTI STIX — needs type=indicator|malware + name + created + x_opencti_score
    const opencti = parseOpenCTI(obj);
    if (opencti) return opencti;

    // PhishTank / URLhaus — needs url + submission_time + phish_detail_url|verified
    const phishtank = parsePhishTank(obj);
    if (phishtank) return phishtank;

    // Recorded Future TI — needs entity.type + risk.score + entity.name
    const recordedFuture = parseRecordedFuture(obj);
    if (recordedFuture) return recordedFuture;

    // ── Batch 17 JSON parsers ────────────────────────────────────────────────

    // Cisco Meraki MX dashboard event — needs occurredAt + network.name + type=security_event
    const merakiJson = parseCiscoMerakiJson(obj);
    if (merakiJson) return merakiJson;

    // Azure AD / Entra ID signin — needs userPrincipalName + ipAddress + createdDateTime
    const azureADJson = parseAzureADJson(obj);
    if (azureADJson) return azureADJson;

    // Zscaler ZIA — needs url + action=Allowed|Blocked + time (distinct from ZPA)
    const ziaJson = parseZscalerZIA(obj);
    if (ziaJson) return ziaJson;

    // Email threat (combined format) — needs threatId + attackType + messages[]
    const emailThreat = parseEmailThreat(obj);
    if (emailThreat) return emailThreat;

    // Stamus Networks (extended) — needs event_type=alert + alert.signature + alert.severity(number)
    const stamusNetworks = parseStamusNetworks(obj);
    if (stamusNetworks) return stamusNetworks;

    // ── Batch 16 JSON parsers ────────────────────────────────────────────────

    // AWS GuardDuty JSON — needs type=Category:Service/Sub + severity(number) + accountId
    const guardDutyJson = parseGuardDutyJson(obj);
    if (guardDutyJson) return guardDutyJson;

    // AWS Config compliance JSON — needs configRuleName + complianceType
    const awsConfigJson = parseAWSConfigJson(obj);
    if (awsConfigJson) return awsConfigJson;

    // GCP Cloud Audit Log JSON — needs protoPayload.methodName + logName=cloudaudit
    const gcpAuditJson = parseGCPAuditJson(obj);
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

    // Bug Bounty (HackerOne/Bugcrowd) — needs type=report + severity.rating + title
    const bugBounty = parseBugBounty(obj);
    if (bugBounty) return bugBounty;

    // Semgrep SAST — needs check_id + path + extra.severity
    const semgrep = parseSemgrep(obj);
    if (semgrep) return semgrep;

    // Container Scan (Anchore/Grype) — needs vulnerability.id=CVE-* + artifact.name
    const containerScan = parseContainerScan(obj);
    if (containerScan) return containerScan;

    // IaC Scan (KICS/Checkov) — needs check_id=CKV_* + check_result + file_path
    const iacScan = parseIaCScan(obj);
    if (iacScan) return iacScan;

    // ── Batch 15 JSON parsers ────────────────────────────────────────────────

    // Trend Micro Vision One / XDR — needs alertProvider + severity + model
    const tmXDR = parseTrendMicroXDR(obj);
    if (tmXDR) return tmXDR;

    // Microsoft Defender XDR — needs alertType + serviceSource + title
    const msDefXDR = parseMSDefenderXDR(obj);
    if (msDefXDR) return msDefXDR;

    // Deep Instinct — needs threat_severity + file_name + device_name + STATIC_ANALYSIS|BEHAVIORAL
    const deepInstinct = parseDeepInstinct(obj);
    if (deepInstinct) return deepInstinct;

    // IBM QRadar offense — needs offense_type(number) + severity(number) + description
    const qradarJson = parseQRadarJson(obj);
    if (qradarJson) return qradarJson;

    // Nessus / Tenable.sc — needs plugin_id + severity(number) + plugin_name + host.ip
    const nessus = parseNessusScan(obj);
    if (nessus) return nessus;

    // WithSecure / F-Secure Elements — needs engine=epProtection|epDetection + severity + device
    const withSecure = parseWithSecure(obj);
    if (withSecure) return withSecure;

    // ── Batch 14 JSON parsers ────────────────────────────────────────────────

    // Sophos XG JSON — needs type=Event::Firewall|ATP|IPS + date
    const sophosXGJson = parseSophosXGJson(obj);
    if (sophosXGJson) return sophosXGJson;

    // ExtraHop Reveal(x) JSON — needs risk_score + participants[] + categories[]
    const extraHopJson = parseExtraHopJson(obj);
    if (extraHopJson) return extraHopJson;

    // Vectra AI JSON — needs threat(number) + certainty(number) + src_ip|account_name
    const vectraJson = parseVectraJson(obj);
    if (vectraJson) return vectraJson;

    // ThreatLocker — needs type=*Blocked|Allowed + computer + application
    const threatlocker = parseThreatLocker(obj);
    if (threatlocker) return threatlocker;

    // CyberArk PAS — needs Type=CyberArk or PAMActionID + Username
    const cyberarkJson = (NG.has(6519138)||NG.has(7364973)) ? parseCyberArkJson(obj) : null; /*lit:cyberark,pamactionid*/
    if (cyberarkJson) return cyberarkJson;

    // Deception (Attivo/Smokescreen) — needs attacker_ip + alert_type + severity
    const deception = parseDeception(obj);
    if (deception) return deception;

    // Sumo Logic CSE — needs signalId + ruleId + severity(number)
    const sumoCSE = parseSumoCSE(obj);
    if (sumoCSE) return sumoCSE;

    // ── Batch 13 JSON parsers ────────────────────────────────────────────────

    // AWS CloudWatch Logs JSON — needs @logGroup or logGroup + @message/message
    const cwJson = parseCloudWatchJson(obj);
    if (cwJson) return cwJson;

    // GitHub Actions CI audit — needs action=workflow_run.* + repository + created_at
    const ghActions = parseGitHubActions(obj);
    if (ghActions) return ghActions;

    // ArgoCD GitOps audit — needs project/app + argo in msg + time
    const argocd = parseArgoCD(obj);
    if (argocd) return argocd;

    // Sysdig Secure (Falco cloud — distinct from parseSysdig) — needs rule + priority + source=syscall|k8s_audit
    const sysdigSecure = parseSysdigSecure(obj);
    if (sysdigSecure) return sysdigSecure;

    // Panther SIEM — needs p_log_type + p_severity + p_rule_id
    const panther = parsePantherSIEM(obj);
    if (panther) return panther;

    // GELF before Traefik — GELF requires version + host + short_message
    const gelf = parseGELF(obj);
    if (gelf) return gelf;

    const traefik = parseTraefik(obj);
    if (traefik) return traefik;

    // ── Vendor JSON parsers recovered from generic-fallback audit ──────────
    // Auth0 tenant log — needs log_id + client_id + short type code + date
    const auth0Log = parseAuth0Log(obj);
    if (auth0Log) return auth0Log;

    // Cloudflare Access audit — needs AppDomain + UserEmail + Allowed
    const cfAccessAudit = parseCloudflareAccessAudit(obj);
    if (cfAccessAudit) return cfAccessAudit;

    // Cloudflare Gateway DNS — needs QueryName + ResolverDecision
    const cfGatewayDns = parseCloudflareGatewayDns(obj);
    if (cfGatewayDns) return cfGatewayDns;

    // Cloudflare Gateway HTTP — needs HTTPHost + URL + an Action or policy
    const cfGatewayHttp = parseCloudflareGatewayHttp(obj);
    if (cfGatewayHttp) return cfGatewayHttp;

    // Docker Engine event — needs Type + Action + Actor + timeNano/scope
    const dockerEvent = parseDockerEngineEvent(obj);
    if (dockerEvent) return dockerEvent;

    // Barracuda Web Security Gateway — needs product=~Barracuda + src_ip/url
    const barracudaWeb = (NG.has(6447474)) ? parseBarracudaWebGateway(obj) : null; /*lit:barracuda*/
    if (barracudaWeb) return barracudaWeb;

    // Snort 3 alert_json — needs gid + sid + msg + src_addr/src_ap
    const snort3 = parseSnort3Alert(obj);
    if (snort3) return snort3;

    // ModSecurity JSON audit — needs transaction.producer.modsecurity
    const modsecJson = parseModSecurityAudit(obj);
    if (modsecJson) return modsecJson;

    // Caddy structured access log — needs logger=http.log.* + request.remote_ip
    const caddy = parseCaddyAccess(obj);
    if (caddy) return caddy;

    // FireEye/Trellix HX — needs appliance + alert object or msg=alert.*
    const fireeyeHx = (NG.has(6385776)) ? parseFireEyeHX(obj) : null; /*lit:appliance*/
    if (fireeyeHx) return fireeyeHx;

    // Generic JSON fallback. MongoDB structured logs put the timestamp at
    // t.$date (canonical extended JSON); honor that nested shape too.
    const _rawTs = obj.timestamp || obj.time || obj["@timestamp"] || obj.ts || obj.created_at || obj.eventTime || obj.event_time || obj?.t?.$date || obj?.t?.["$date"];
    // Handle Unix epoch in number AND string form (10-digit = seconds, 13-digit = ms).
    // A string like "1717459200" is otherwise parsed as NaN by new Date().
    const _ts = (() => {
      if (typeof _rawTs === "number") {
        if (_rawTs > 1e9 && _rawTs < 1e11) return new Date(_rawTs * 1000); // seconds
        if (_rawTs >= 1e12 && _rawTs < 1e14) return new Date(_rawTs);       // millis
        return new Date(_rawTs);
      }
      if (typeof _rawTs === "string") {
        const trimmed = _rawTs.trim();
        if (/^\d{10}$/.test(trimmed)) return new Date(parseInt(trimmed, 10) * 1000);
        if (/^\d{13}$/.test(trimmed)) return new Date(parseInt(trimmed, 10));
        return new Date(trimmed);
      }
      return new Date();
    })();
    // The nested and case-variant reads live in a bounded module — see
    // server/parsers/jsonFallbackFields.ts for what may be added to them.
    const { srcIp: _nestedSrcIp, dstIp: _nestedDstIp, user: _nestedUser,
            caseSrcIp: _caseSrcIp, caseUser: _caseUser, action: _nestedAction,
            level: _altLevel } = jsonFallbackFields(obj);
    return {
      timestamp: _ts,
      // `source` is REQUIRED, so a product whose name is under any other key did
      // not arrive empty — it arrived as the literal string "json", which cannot
      // be filtered, grouped or attributed to anything. Splunk's `sourcetype`,
      // CEF's `deviceProduct` and a plain `product` all landed there.
      //
      // Appended AFTER the existing four, not merged into them: the current
      // order prefers a MACHINE name (`hostname`, `host`) over a PRODUCT name,
      // which is arguably backwards for a column that attributes the log
      // source — but changing it moves records that resolve today, so it is a
      // separate decision needing its own evidence. Recorded rather than taken.
      source: _str(obj.source) || _str(obj.hostname) || _str(obj.host) || _str(obj.service)
        || _str(obj.product) || _str(obj.Product) || _str(obj.sourcetype)
        || _str(obj.logSource) || _str(obj.log_source)
        || _str(obj.deviceProduct) || _str(obj.device_product) || _str(obj.serviceName)
        || _str(obj.vendor) || _str(obj.Vendor) || "json",
      // `_altLevel` is last, so a product that states `level` or `severity`
      // outright is unaffected. Without it everything else came out `info` —
      // and the schema requires a level, so that was a confident wrong value
      // sitting below every alerting threshold, not an empty field.
      level: normalizeLevel(_str(obj.level) || _str(obj.severity) || _str(obj.log_level)
        || _str(obj.s) || _altLevel || "info"),
      // Same shape: `category` is REQUIRED, so a record whose product said
      // "authentication" under a different key arrived as "application" — a
      // confident wrong value in a column used for filtering and grouping.
      // `Category`/`Type` are case siblings of keys already read; `event_type`
      // and `eventType` are siblings of `type`; `event_category` and
      // `eventCategory` are siblings of `category`.
      //
      // `kind` and `event.kind` are NOT added. ECS defines `event.kind` as a
      // small fixed vocabulary — alert, event, metric, state, signal — which
      // says what KIND of record this is, not what domain it belongs to. It is
      // a different field, not another spelling of this one.
      //
      // Safe to widen because _houseCategory answers undefined for anything
      // outside the house vocabulary, so a junk value falls through rather than
      // landing in the column.
      category: _houseCategory(obj.category) || _houseCategory(obj.Category)
        || _houseCategory(obj.type) || _houseCategory(obj.Type)
        || _houseCategory(obj.facility) || _houseCategory(obj?.event?.category)
        || _houseCategory(obj.event_type) || _houseCategory(obj.eventType)
        || _houseCategory(obj.event_category) || _houseCategory(obj.eventCategory)
        || _houseCategory(obj.c) || "application",
      // `message` is REQUIRED, and its fallback is a raw JSON dump — so a product
      // whose sentence sat under any other spelling did not lose it, it buried
      // it: the column an analyst reads showed serialised JSON instead of
      // "Failed login for user alice from 203.0.113.9". Fifteen spellings did
      // that, including `Message` (what Windows and Azure write), `short_message`
      // (REQUIRED by GELF, so every Graylog shipper) and `@message` (Logstash).
      //
      // GELF order is deliberate: `short_message` is the summary line and
      // `full_message` the long form with the backtrace, so the summary wins.
      //
      // REFUSED, because each names something narrower or different, and a JSON
      // dump at least does not misrepresent which field is the event's sentence:
      // `description` and `summary` (in a vulnerability record these are static
      // prose about the finding, not a narrative of what happened), `reason` (a
      // fragment presented as the whole message) and `text` (no specification
      // behind it — it is whatever the producer felt like).
      message: _str(obj.message) || _str(obj.msg) || _str(obj.log)
        || _str(obj.Message) || _str(obj.MSG)
        || _str(obj.messageText) || _str(obj.MessageText)
        || _str(obj.logMessage) || _str(obj.eventMessage) || _str(obj.event_message)
        || _str(obj["@message"]) || _str(obj.short_message) || _str(obj.full_message)
        || JSON.stringify(obj).substring(0, 500),
      sourceIp: safeIp(_str(obj.source_ip) || _str(obj.src_ip) || _str(obj.src) || _str(obj.client_ip) || _str(obj.remote_addr) || _str(obj.ClientIP) || _str(obj.clientIP) || _str(obj.remotehost) || _str(obj.remote_host) || _str(obj.sourceIPAddress) || _str(obj.SourceIP) || _str(obj.ip) || _str(obj.ipAddress) || _str(obj.callerIpAddress) || _str(obj.callerIp) || _str(obj.srcaddr) || _str(obj.aip) || _str(obj.x_forwarded_for) || _str(obj.reqEndUserIP) || _str(obj.PROXY_HOST) || _caseSrcIp || _nestedSrcIp),
      destinationIp: safeIp(_str(obj.dest_ip) || _str(obj.dst_ip) || _str(obj.destination_ip)
        || _str(obj.destinationIp) || _str(obj.dstIp) || _str(obj.destIp) || _nestedDstIp),
      // The schema carries ONE port and it is the destination, so every spelling
      // here is a destination spelling. `dport` is the iptables/CEF short form.
      port: safePort(typeof obj.port === "number" ? obj.port
        : safePort(obj.port ?? obj.Port ?? obj.dst_port ?? obj.dest_port ?? obj.destination_port
          ?? obj.destinationPort ?? obj.DestinationPort ?? obj.dstPort ?? obj.dport)),
      // `ip_proto` / `ipproto` are read by the KV lane; the agreement section of
      // the spelling gate caught this lane not reading them.
      protocol: safeProto(_str(obj.protocol) || _str(obj.Protocol) || _str(obj.proto) || _str(obj.Proto)
        || _str(obj.ip_proto) || _str(obj.ipProto) || _str(obj.ipproto)),
      // `Action` and `eventAction` are spellings of `action`. `outcome`,
      // `result`, `verdict`, `disposition` and `status` are NOT — they are
      // different fields with their own meanings, and `status` is an HTTP code
      // as often as it is a verdict, so reading them here would invent one.
      action: _str(obj.action) || _str(obj.Action) || _str(obj.event_action)
        || _str(obj.eventAction) || _str(_nestedAction),
      // `user_name` and `UserName` were read and `userName` was not; `upn` was
      // read and `UPN` was not.
      //
      // `account`, `accountName`, `account_name` and `principal` were refused
      // here one release ago, on the grounds that an account may name a tenant
      // and that neither had an accepted sibling to be consistent with. The
      // second half of that was simply wrong: the generic KV lane has always
      // read `account`, `accountname` and `principal` into this same column, so
      // the two lanes disagreed about the same logical key and a record's user
      // depended on whether the vendor shipped JSON or key=value. The first
      // half is not borne out either — every real corpus line using those keys
      // carries a person or a service account (pfischer, svc_sql, root, jsmith,
      // jdoe@EXAMPLE.COM), none a tenant. Aligned to the lane that had the
      // precedent.
      //
      // `login`, `subject`, `userid` and `user_id` stay out, and stay out of
      // BOTH lanes: neither lane reads them, `subject` may be an email's
      // subject line, and an id is not a principal — the rule the comment above
      // states, that a fabricated user is worse than an empty one.
      // The fallback set no `application` at all, so the producing program was
      // dropped even when the record named it outright. Unlike the columns
      // above this one is OPTIONAL, so the old behaviour was an honest absence
      // rather than a wrong value — but `app`, `appName` and `process.name` are
      // in front of us and cost nothing to read.
      //
      // `service` is NOT read here: the source chain already claims it, and
      // filing one value as both the log source and the producing program
      // states twice over something the record said once.
      application: _str(obj.application) || _str(obj.app) || _str(obj.appName)
        || _str(obj.app_name) || _str(obj.AppName) || _str(obj.program)
        || _str(obj.processName) || _str(obj.process_name) || _str(obj.ProcessName)
        || _str(obj?.process?.name) || (typeof obj.process === "string" ? obj.process : undefined)
        || undefined,
      user: safeUser(_str(obj.user) || _str(obj.username) || _str(obj.userName) || _str(obj.Username)
        || _str(obj.user_name) || _str(obj.UserName) || _str(obj.account) || _str(obj.accountName)
        || _str(obj.account_name) || _str(obj.principal) || _str(_nestedUser) || _caseUser),
      // Siblings of what is already read: `hostname` -> Hostname/HostName/
      // hostName/host_name, `computer` -> Computer/ComputerName/computerName,
      // `MachineName` -> machineName/machine_name.
      //
      // Bare `Host` is deliberately NOT added even though lowercase `host` is
      // read here. In a JSON web log `Host` is the HTTP Host header, which names
      // the DESTINATION the client asked for, not the machine that wrote the
      // line — the exact confusion the asset-column work had to undo for
      // WatchGuard, squid and postfix. The lowercase key already carries that
      // exposure; widening it to a second spelling would double it for nothing.
      hostname: _str(obj.hostname) || _str(obj.Hostname) || _str(obj.HostName) || _str(obj.hostName)
        || _str(obj.host_name) || _str(obj.host)
        || _str(obj.computer) || _str(obj.Computer) || _str(obj.ComputerName) || _str(obj.computerName) || _str(obj.computer_name)
        || _str(obj.MachineName) || _str(obj.machineName) || _str(obj.machine_name),
      rawLine: line,
      parserUsed: "json",
    };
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
