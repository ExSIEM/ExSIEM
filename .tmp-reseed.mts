import { seedOutOfBoxRules } from "./server/outOfBoxRules";
import { seedCloudDetectionRules } from "./server/cloudDetectionRules";
import { seedAiSecurityRules } from "./server/aiSecurityRules";
const r = await seedOutOfBoxRules();
const c = await seedCloudDetectionRules(process.env.BENCH_TENANT ?? "default");
const a = await seedAiSecurityRules(process.env.BENCH_TENANT ?? "default");
console.log("seed:", JSON.stringify({ outOfBox: r, cloud: c, ai: a }));
process.exit(0);
