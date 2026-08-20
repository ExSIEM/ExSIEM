const { seedOutOfBoxRules } = await import("./server/outOfBoxRules.ts");
for (let i = 1; i <= 3; i++) {
  const t = Date.now();
  const r = await seedOutOfBoxRules();
  console.log(`PASS${i}`, JSON.stringify(r), Date.now()-t, "ms");
}
process.exit(0);
