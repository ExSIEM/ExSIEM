process.env.EXSIEM_OFFLINE ||= "true";
const oob = await import("/home/user/ExSIEM-fixed/server/outOfBoxRules.ts");
const { isSafeRegexShape } = await import("/home/user/ExSIEM-fixed/server/customParserEngine.ts");
const cloud = await import("/home/user/ExSIEM-fixed/server/cloudDetectionRules.ts");
const ai = await import("/home/user/ExSIEM-fixed/server/aiSecurityRules.ts");
const lib = [...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape), ...cloud.ALL_CLOUD_RULES, ...ai.ALL_AI_SECURITY_RULES];
const CHAIN = /[A-Za-z]{3,}(\.\*|\.\+)[A-Za-z]{3,}(\.\*|\.\+)[A-Za-z]{3,}/;
const prose = lib.filter(r => (r.conditions ?? []).some(c => CHAIN.test(String(c.value ?? ""))));
console.log("library:", lib.length, " prose-chain rules:", prose.length);
