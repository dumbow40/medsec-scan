import { Injectable } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient({ log: ['query'] });

@Injectable()
export class PatientService {
  async search(name: string) {
    return prisma.$queryRawUnsafe(`SELECT * FROM "Patient" WHERE name = '${name}'`);
  }

  async create(req: any) {
    return prisma.patient.create({ data: req.body });
  }
}
