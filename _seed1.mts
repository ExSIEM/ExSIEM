const { seedOutOfBoxRules } = await import("./server/outOfBoxRules.ts");
const t = Date.now(); const r = await seedOutOfBoxRules();
console.log("RESULT", JSON.stringify(r), Date.now()-t, "ms"); process.exit(0);
