import { seedOutOfBoxRules } from "./server/outOfBoxRules";
import { seedCloudDetectionRules } from "./server/cloudDetectionRules";
import { seedAiSecurityRules } from "./server/aiSecurityRules";
await seedOutOfBoxRules("default"); await seedCloudDetectionRules("default");
try { await (seedAiSecurityRules as any)("default"); } catch {}
console.log("seeded"); process.exit(0);
