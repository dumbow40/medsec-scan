// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import { PrismaClient, Prisma } from '@prisma/client';

// ruleid: medsec.prisma.query-logging
const prisma = new PrismaClient({ log: ['query', 'error'] });
// ok: medsec.prisma.query-logging
const prisma2 = new PrismaClient({ log: ['warn', 'error'] });

export async function search(name: string, req: any, order: string) {
  // ruleid: medsec.prisma.raw-unsafe
  await prisma.$queryRawUnsafe(`SELECT * FROM "Patient" WHERE name = '${name}'`);
  // ok: medsec.prisma.raw-unsafe
  await prisma.$queryRawUnsafe('SELECT * FROM "Patient" WHERE name = $1', name);
  // ok: medsec.prisma.raw-unsafe
  await prisma.$queryRaw`SELECT * FROM "Patient" WHERE name = ${name}`;
  // ruleid: medsec.prisma.raw-helper
  await prisma.$queryRaw`SELECT * FROM "Patient" ORDER BY ${Prisma.raw(order)}`;
  // ruleid: medsec.prisma.mass-assignment
  await prisma.user.create({ data: req.body });
  // ruleid: medsec.prisma.mass-assignment
  await prisma.user.update({ where: { id: 1 }, data: { ...req.body, updatedAt: new Date() } });
  // ok: medsec.prisma.mass-assignment
  await prisma.user.create({ data: { name: req.body.name, email: req.body.email } });
}
