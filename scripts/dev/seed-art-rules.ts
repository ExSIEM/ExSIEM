import { db } from '../../server/db.js';
import { tenants, correlationRules } from '../../shared/schema.js';
import { seedOutOfBoxRules } from '../../server/outOfBoxRules.js';

async function main() {
  await db.insert(tenants).values({
    id: 'art-test-tenant',
    name: 'ART Test Tenant',
    slug: 'art-test',
    plan: 'enterprise',
    isActive: true,
    contactEmail: 'art-test@exsiem.local',
  }).onConflictDoNothing();
  console.log('Tenant ready');

  const result = await seedOutOfBoxRules();
  console.log('Seed result:', JSON.stringify(result));

  const rows = await db.select().from(correlationRules).limit(1);
  console.log('Sample rule:', rows[0]?.name ?? 'none');
  process.exit(0);
}
main().catch(e => { console.error(e.message); process.exit(1); });
