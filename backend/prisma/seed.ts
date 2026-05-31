import bcrypt from "bcryptjs";
import QRCode from "qrcode";
import {
  ComplianceStatus,
  ExtinguisherStatus,
  MaintenanceStatus,
  NotificationChannel,
  NotificationType,
  PrismaClient,
  Role,
} from "@prisma/client";

const prisma = new PrismaClient();

function dateFromNow(days: number) {
  const date = new Date();
  date.setDate(date.getDate() + days);
  return date;
}

async function main() {
  await prisma.auditLog.deleteMany();
  await prisma.notification.deleteMany();
  await prisma.maintenanceRecord.deleteMany();
  await prisma.extinguisher.deleteMany();
  await prisma.customer.deleteMany();
  await prisma.notificationRule.deleteMany();
  await prisma.appSetting.deleteMany();
  await prisma.user.deleteMany();

  const admin = await prisma.user.create({
    data: {
      name: "FireGuard Admin",
      email: "admin@fireguard.local",
      passwordHash: await bcrypt.hash("Admin12345!", 12),
      role: Role.SUPER_ADMIN,
    },
  });

  const staff = await prisma.user.create({
    data: {
      name: "Operations Staff",
      email: "staff@fireguard.local",
      passwordHash: await bcrypt.hash("Staff12345!", 12),
      role: Role.STAFF,
    },
  });

  const acme = await prisma.customer.create({
    data: {
      companyName: "Acme Manufacturing",
      contactName: "Lerato Mokoena",
      email: "safety@acme.example",
      phone: "+27 11 555 0120",
      address: "12 Foundry Road, Johannesburg",
      complianceStatus: ComplianceStatus.AT_RISK,
    },
  });

  const apex = await prisma.customer.create({
    data: {
      companyName: "Apex Retail Group",
      contactName: "Daniel Jacobs",
      email: "facilities@apex.example",
      phone: "+27 21 555 0199",
      address: "8 Harbour Avenue, Cape Town",
      complianceStatus: ComplianceStatus.COMPLIANT,
    },
  });

  const extinguishers = await Promise.all([
    prisma.extinguisher.create({
      data: {
        serialNumber: "FG-ACME-1001",
        type: "CO2",
        location: "Generator Room",
        manufacturer: "SafeTech",
        model: "CO2-5KG",
        capacity: "5kg",
        installedAt: dateFromNow(-700),
        lastServicedAt: dateFromNow(-90),
        nextMaintenanceAt: dateFromNow(14),
        expiryDate: dateFromNow(24),
        status: ExtinguisherStatus.CRITICAL,
        customerId: acme.id,
        notes: "High priority unit near electrical equipment.",
      },
    }),
    prisma.extinguisher.create({
      data: {
        serialNumber: "FG-ACME-1002",
        type: "Dry Powder",
        location: "Warehouse B",
        manufacturer: "FlameStop",
        model: "DP-9KG",
        capacity: "9kg",
        installedAt: dateFromNow(-300),
        lastServicedAt: dateFromNow(-60),
        nextMaintenanceAt: dateFromNow(45),
        expiryDate: dateFromNow(160),
        status: ExtinguisherStatus.ACTIVE,
        customerId: acme.id,
      },
    }),
    prisma.extinguisher.create({
      data: {
        serialNumber: "FG-APEX-2001",
        type: "Foam",
        location: "Food Court",
        manufacturer: "SafeTech",
        model: "FM-6L",
        capacity: "6L",
        installedAt: dateFromNow(-520),
        lastServicedAt: dateFromNow(-350),
        nextMaintenanceAt: dateFromNow(-5),
        expiryDate: dateFromNow(300),
        status: ExtinguisherStatus.MAINTENANCE_DUE,
        customerId: apex.id,
      },
    }),
    prisma.extinguisher.create({
      data: {
        serialNumber: "FG-APEX-2002",
        type: "Water",
        location: "Basement Parking",
        manufacturer: "FlameStop",
        model: "WT-9L",
        capacity: "9L",
        installedAt: dateFromNow(-1100),
        lastServicedAt: dateFromNow(-450),
        nextMaintenanceAt: dateFromNow(7),
        expiryDate: dateFromNow(-20),
        status: ExtinguisherStatus.EXPIRED,
        customerId: apex.id,
      },
    }),
  ]);

  for (const extinguisher of extinguishers) {
    const qrCode = await QRCode.toDataURL(`http://localhost:3000/extinguishers/${extinguisher.id}`);
    await prisma.extinguisher.update({ where: { id: extinguisher.id }, data: { qrCode } });
  }

  await prisma.maintenanceRecord.createMany({
    data: [
      {
        customerId: acme.id,
        extinguisherId: extinguishers[0].id,
        scheduledAt: dateFromNow(14),
        status: MaintenanceStatus.SCHEDULED,
        technician: "Nomsa Dlamini",
        notes: "Inspect pressure, hose, and seal.",
      },
      {
        customerId: apex.id,
        extinguisherId: extinguishers[2].id,
        scheduledAt: dateFromNow(-5),
        status: MaintenanceStatus.IN_PROGRESS,
        technician: "Pieter Botha",
        notes: "Overdue service currently assigned.",
      },
    ],
  });

  await prisma.notification.createMany({
    data: [
      {
        type: NotificationType.EXPIRY,
        channel: NotificationChannel.IN_APP,
        title: "Critical expiry warning",
        message: "FG-ACME-1001 expires in less than 30 days.",
        customerId: acme.id,
        extinguisherId: extinguishers[0].id,
      },
      {
        type: NotificationType.MAINTENANCE,
        channel: NotificationChannel.EMAIL,
        title: "Maintenance overdue",
        message: "FG-APEX-2001 maintenance is overdue.",
        customerId: apex.id,
        extinguisherId: extinguishers[2].id,
        sentAt: new Date(),
      },
    ],
  });

  await prisma.notificationRule.createMany({
    data: [
      { name: "Expiry early warning", daysBeforeExpiry: 60, emailEnabled: true, smsEnabled: false, inAppEnabled: true },
      { name: "Critical expiry alert", daysBeforeExpiry: 30, emailEnabled: true, smsEnabled: true, inAppEnabled: true },
      { name: "Final expiry alert", daysBeforeExpiry: 7, emailEnabled: true, smsEnabled: true, inAppEnabled: true },
    ],
  });

  await prisma.appSetting.createMany({
    data: [
      { key: "email.from", value: "no-reply@fireguard.local" },
      { key: "sms.provider", value: "stub" },
      { key: "notification.digestHour", value: "06:00" },
    ],
  });

  await prisma.auditLog.createMany({
    data: [
      { action: "SEED", entity: "System", description: "Seed data loaded", userId: admin.id },
      { action: "LOGIN", entity: "User", entityId: String(staff.id), description: "Example staff login tracked", userId: staff.id },
    ],
  });

  console.log("Seed complete");
  console.log("Admin login: admin@fireguard.local / Admin12345!");
  console.log("Staff login: staff@fireguard.local / Staff12345!");
}

main()
  .catch((error) => {
    console.error(error);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
