// Seeds ALL three libraries. The out-of-box seeder alone leaves the cloud and AI
// rules absent, which shows up in the efficacy gate as ~13 MISSED scenarios that
// look like a regression and are not — a freshly provisioned database has never
// run the other two seeders.
import { seedOutOfBoxRules } from "./server/outOfBoxRules";
import { seedCloudDetectionRules } from "./server/cloudDetectionRules";
import { seedAiSecurityRules } from "./server/aiSecurityRules";
const r = await seedOutOfBoxRules();
const c = await seedCloudDetectionRules(process.env.BENCH_TENANT ?? "default");
const a = await seedAiSecurityRules(process.env.BENCH_TENANT ?? "default");
console.log("seed result:", JSON.stringify({ outOfBox: r, cloud: c, ai: a }));
process.exit(0);
