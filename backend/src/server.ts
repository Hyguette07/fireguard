import "dotenv/config";
import bcrypt from "bcryptjs";
import cors from "cors";
import crypto from "node:crypto";
import express, { type NextFunction, type Request, type Response } from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import jwt from "jsonwebtoken";
import morgan from "morgan";
import nodemailer from "nodemailer";
import cron from "node-cron";
import QRCode from "qrcode";
import swaggerUi from "swagger-ui-express";
import winston from "winston";
import { z } from "zod";
import {
  ComplianceStatus,
  ExtinguisherStatus,
  MaintenanceStatus,
  NotificationChannel,
  NotificationType,
  Prisma,
  Role,
} from "@prisma/client";
import { prisma } from "./prisma.js";

type AuthRequest = Request & {
  user?: {
    id: number;
    role: Role;
    email: string;
  };
};

const app = express();
const port = Number(process.env.PORT ?? 4000);
const frontendOrigin = process.env.FRONTEND_ORIGIN ?? "http://localhost:3000";
const jwtSecret = process.env.JWT_SECRET ?? "replace-this-secret-in-production";
const expirySoonDays = Number(process.env.EXPIRY_SOON_DAYS ?? 60);
const criticalDays = Number(process.env.CRITICAL_EXPIRY_DAYS ?? 30);

const logger = winston.createLogger({
  level: "info",
  format: winston.format.combine(winston.format.timestamp(), winston.format.json()),
  transports: [new winston.transports.Console()],
});

const mailer = process.env.SMTP_HOST
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT ?? 587),
      secure: process.env.SMTP_SECURE === "true",
      auth: process.env.SMTP_USER && process.env.SMTP_PASSWORD
        ? {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASSWORD,
          }
        : undefined,
    })
  : nodemailer.createTransport({
      jsonTransport: true,
    });

app.use(helmet());
app.use(cors({ origin: frontendOrigin, credentials: true }));
app.use(express.json({ limit: "1mb" }));
app.use(morgan("combined"));
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: true,
    legacyHeaders: false,
  }),
);

const swaggerDocument = {
  openapi: "3.0.0",
  info: {
    title: "FireGuard Pro API",
    version: "1.0.0",
    description: "Enterprise fire extinguisher management API",
  },
  servers: [{ url: `http://localhost:${port}` }],
  paths: {
    "/api/auth/register": { post: { summary: "Register user" } },
    "/api/auth/login": { post: { summary: "Login user" } },
    "/api/customers": { get: { summary: "List customers" }, post: { summary: "Create customer" } },
    "/api/extinguishers": { get: { summary: "List extinguishers" }, post: { summary: "Create extinguisher" } },
    "/api/maintenance": { get: { summary: "List maintenance" }, post: { summary: "Schedule maintenance" } },
    "/api/notifications": { get: { summary: "List notifications" } },
    "/api/reports/customers": { get: { summary: "Customer report" } },
    "/api/audit-logs": { get: { summary: "Audit logs" } },
  },
};

app.use("/api/docs", swaggerUi.serve, swaggerUi.setup(swaggerDocument));

function signToken(user: { id: number; role: Role; email: string }) {
  return jwt.sign(user, jwtSecret, { expiresIn: "8h" });
}

function requireAuth(roles: Role[] = []) {
  return (request: AuthRequest, response: Response, next: NextFunction) => {
    const header = request.headers.authorization;
    const token = header?.startsWith("Bearer ") ? header.slice(7) : undefined;

    if (!token) {
      response.status(401).json({ error: "Authentication required" });
      return;
    }

    try {
      const payload = jwt.verify(token, jwtSecret) as NonNullable<AuthRequest["user"]>;
      request.user = payload;

      if (roles.length && !roles.includes(payload.role)) {
        response.status(403).json({ error: "Insufficient permissions" });
        return;
      }

      next();
    } catch {
      response.status(401).json({ error: "Invalid or expired token" });
    }
  };
}

function validate<T extends z.ZodTypeAny>(schema: T, data: unknown): z.infer<T> {
  return schema.parse(data);
}

function parseId(request: Request) {
  const id = Number(request.params.id);
  if (!Number.isInteger(id) || id < 1) {
    throw Object.assign(new Error("Invalid id"), { statusCode: 400 });
  }
  return id;
}

function isCustomer(request: AuthRequest) {
  return request.user?.role === Role.CUSTOMER;
}

function customerOwnerWhere(request: AuthRequest) {
  return isCustomer(request) ? { email: request.user!.email } : {};
}

function extinguisherOwnerWhere(request: AuthRequest) {
  return isCustomer(request) ? { customer: { email: request.user!.email } } : {};
}

async function ensureCustomerAccess(request: AuthRequest, customerId: number) {
  if (!isCustomer(request)) return;
  const customer = await prisma.customer.findUnique({ where: { id: customerId } });
  if (!customer || customer.email !== request.user!.email) {
    throw Object.assign(new Error("You can only access your own customer record"), { statusCode: 403 });
  }
}

async function audit(request: AuthRequest, action: string, entity: string, description: string, entityId?: string) {
  await prisma.auditLog.create({
    data: {
      action,
      entity,
      entityId,
      description,
      userId: request.user?.id,
      ipAddress: request.ip,
      userAgent: request.headers["user-agent"],
    },
  });
}

function csv(rows: Record<string, unknown>[]) {
  if (!rows.length) return "";
  const headers = Object.keys(rows[0]);
  const escape = (value: unknown) => `"${String(value ?? "").replaceAll('"', '""')}"`;
  return [headers.join(","), ...rows.map((row) => headers.map((header) => escape(row[header])).join(","))].join("\n");
}

function reportResponse(request: Request, response: Response, rows: Record<string, unknown>[]) {
  if (request.query.format === "csv") {
    response.setHeader("Content-Type", "text/csv");
    response.setHeader("Content-Disposition", "attachment; filename=fireguard-report.csv");
    response.send(csv(rows));
    return;
  }

  response.json({ rows });
}

function daysUntil(date: Date) {
  return Math.ceil((date.getTime() - Date.now()) / 86_400_000);
}

function statusForExtinguisher(expiryDate: Date, nextMaintenanceAt?: Date | null) {
  if (nextMaintenanceAt && nextMaintenanceAt.getTime() <= Date.now()) return ExtinguisherStatus.MAINTENANCE_DUE;
  const days = daysUntil(expiryDate);
  if (days < 0) return ExtinguisherStatus.EXPIRED;
  if (days <= criticalDays) return ExtinguisherStatus.CRITICAL;
  if (days <= expirySoonDays) return ExtinguisherStatus.EXPIRING_SOON;
  return ExtinguisherStatus.ACTIVE;
}

async function createNotification(data: {
  type: NotificationType;
  channel?: NotificationChannel;
  title: string;
  message: string;
  customerId?: number;
  userId?: number;
  extinguisherId?: number;
}) {
  const channel = data.channel ?? NotificationChannel.IN_APP;
  const notification = await prisma.notification.create({
    data: {
      type: data.type,
      channel,
      title: data.title,
      message: data.message,
      customerId: data.customerId,
      userId: data.userId,
      extinguisherId: data.extinguisherId,
      sentAt: channel !== NotificationChannel.IN_APP ? new Date() : undefined,
    },
  });

  if (data.customerId && channel !== NotificationChannel.SMS) {
    const customer = data.customerId ? await prisma.customer.findUnique({ where: { id: data.customerId } }) : null;
    if (customer?.email) {
      try {
        await mailer.sendMail({
          from: process.env.EMAIL_FROM ?? "no-reply@fireguard.local",
          to: customer.email,
          subject: data.title,
          text: data.message,
          html: `<p>${data.message}</p>`,
        });

        if (channel !== NotificationChannel.EMAIL) {
          await prisma.notification.create({
            data: {
              type: data.type,
              channel: NotificationChannel.EMAIL,
              title: data.title,
              message: data.message,
              customerId: data.customerId,
              userId: data.userId,
              extinguisherId: data.extinguisherId,
              sentAt: new Date(),
            },
          });
        }
      } catch (error) {
        logger.error("Email notification failed", { customerId: data.customerId, error });
      }
    }
  }

  return notification;
}

async function refreshExtinguisherStatuses() {
  const extinguishers = await prisma.extinguisher.findMany();
  let updated = 0;

  for (const extinguisher of extinguishers) {
    const nextStatus = statusForExtinguisher(extinguisher.expiryDate, extinguisher.nextMaintenanceAt);

    if (nextStatus !== extinguisher.status) {
      await prisma.extinguisher.update({
        where: { id: extinguisher.id },
        data: { status: nextStatus },
      });
      updated += 1;

      if (
        nextStatus === ExtinguisherStatus.EXPIRING_SOON ||
        nextStatus === ExtinguisherStatus.CRITICAL ||
        nextStatus === ExtinguisherStatus.EXPIRED
      ) {
        await createNotification({
          type: NotificationType.EXPIRY,
          title: `Extinguisher ${nextStatus.toLowerCase().replace("_", " ")}`,
          message: `${extinguisher.serialNumber} at ${extinguisher.location} is ${nextStatus.toLowerCase().replace("_", " ")}.`,
          customerId: extinguisher.customerId,
          extinguisherId: extinguisher.id,
        });
      }
    }
  }

  return updated;
}

cron.schedule("0 6 * * *", async () => {
  try {
    const updated = await refreshExtinguisherStatuses();
    logger.info("Daily expiry monitor completed", { updated });
  } catch (error) {
    logger.error("Daily expiry monitor failed", { error });
  }
});

const registerSchema = z.object({
  name: z.string().min(2),
  email: z.string().email(),
  password: z.string().min(8),
  role: z.nativeEnum(Role).optional(),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

const customerSchema = z.object({
  companyName: z.string().min(2),
  contactName: z.string().min(2),
  email: z.string().email(),
  phone: z.string().optional(),
  address: z.string().optional(),
  complianceStatus: z.nativeEnum(ComplianceStatus).optional(),
});

const extinguisherSchema = z.object({
  serialNumber: z.string().min(2),
  type: z.string().min(2),
  location: z.string().min(2),
  manufacturer: z.string().optional(),
  model: z.string().optional(),
  capacity: z.string().optional(),
  installedAt: z.coerce.date().optional(),
  lastServicedAt: z.coerce.date().optional(),
  nextMaintenanceAt: z.coerce.date().optional(),
  expiryDate: z.coerce.date(),
  notes: z.string().optional(),
  customerId: z.number().int().positive(),
});

const maintenanceSchema = z.object({
  extinguisherId: z.number().int().positive(),
  customerId: z.number().int().positive(),
  scheduledAt: z.coerce.date(),
  completedAt: z.coerce.date().optional(),
  status: z.nativeEnum(MaintenanceStatus).optional(),
  technician: z.string().optional(),
  notes: z.string().optional(),
  cost: z.number().nonnegative().optional(),
});

const sendEmailNotificationSchema = z.object({
  customerId: z.number().int().positive(),
  extinguisherId: z.number().int().positive().optional(),
  title: z.string().min(2),
  message: z.string().min(2),
  type: z.nativeEnum(NotificationType).optional(),
});

const notificationRuleSchema = z.object({
  name: z.string().min(2),
  daysBeforeExpiry: z.number().int().positive(),
  emailEnabled: z.boolean().optional(),
  smsEnabled: z.boolean().optional(),
  inAppEnabled: z.boolean().optional(),
  isActive: z.boolean().optional(),
});

app.get("/api/health", (_request, response) => {
  response.json({ ok: true, service: "fireguard-pro-api", timestamp: new Date().toISOString() });
});

app.get("/api/public/extinguishers/:id", async (request, response, next) => {
  try {
    const extinguisher = await prisma.extinguisher.findUnique({
      where: { id: parseId(request) },
      include: { customer: { select: { companyName: true, contactName: true, email: true, phone: true } } },
    });

    if (!extinguisher) {
      response.status(404).json({ error: "Extinguisher not found" });
      return;
    }

    response.json({ extinguisher });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/register", async (request: AuthRequest, response, next) => {
  try {
    const data = validate(registerSchema, request.body);
    const passwordHash = await bcrypt.hash(data.password, 12);
    const userCount = await prisma.user.count();
    const user = await prisma.user.create({
      data: {
        name: data.name,
        email: data.email,
        passwordHash,
        role: userCount === 0 ? Role.SUPER_ADMIN : data.role ?? Role.STAFF,
      },
      select: { id: true, name: true, email: true, role: true, isActive: true },
    });

    await prisma.auditLog.create({
      data: { action: "REGISTER", entity: "User", entityId: String(user.id), description: `${user.email} registered` },
    });

    response.status(201).json({ user, token: signToken(user) });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/login", async (request: AuthRequest, response, next) => {
  try {
    const data = validate(loginSchema, request.body);
    const user = await prisma.user.findUnique({ where: { email: data.email } });

    if (!user || !user.isActive || !(await bcrypt.compare(data.password, user.passwordHash))) {
      response.status(401).json({ error: "Invalid credentials" });
      return;
    }

    await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });
    request.user = { id: user.id, role: user.role, email: user.email };
    await audit(request, "LOGIN", "User", `${user.email} logged in`, String(user.id));

    response.json({
      token: signToken({ id: user.id, role: user.role, email: user.email }),
      user: { id: user.id, name: user.name, email: user.email, role: user.role },
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", requireAuth(), async (request: AuthRequest, response, next) => {
  try {
    await audit(request, "LOGOUT", "User", `${request.user?.email} logged out`, String(request.user?.id));
    response.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/forgot-password", async (request, response, next) => {
  try {
    const { email } = validate(z.object({ email: z.string().email() }), request.body);
    const user = await prisma.user.findUnique({ where: { email } });
    if (user) {
      const resetToken = crypto.randomUUID();
      await prisma.user.update({
        where: { id: user.id },
        data: { resetToken, resetExpiresAt: new Date(Date.now() + 60 * 60 * 1000) },
      });
      logger.info("Password reset token generated", { email, resetToken });
    }
    response.json({ ok: true, message: "If the account exists, a reset link has been generated." });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/reset-password", async (request, response, next) => {
  try {
    const data = validate(z.object({ token: z.string(), password: z.string().min(8) }), request.body);
    const user = await prisma.user.findFirst({
      where: { resetToken: data.token, resetExpiresAt: { gt: new Date() } },
    });
    if (!user) {
      response.status(400).json({ error: "Invalid or expired reset token" });
      return;
    }
    await prisma.user.update({
      where: { id: user.id },
      data: { passwordHash: await bcrypt.hash(data.password, 12), resetToken: null, resetExpiresAt: null },
    });
    response.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/change-password", requireAuth(), async (request: AuthRequest, response, next) => {
  try {
    const data = validate(z.object({ currentPassword: z.string(), newPassword: z.string().min(8) }), request.body);
    const user = await prisma.user.findUniqueOrThrow({ where: { id: request.user!.id } });
    if (!(await bcrypt.compare(data.currentPassword, user.passwordHash))) {
      response.status(400).json({ error: "Current password is incorrect" });
      return;
    }
    await prisma.user.update({ where: { id: user.id }, data: { passwordHash: await bcrypt.hash(data.newPassword, 12) } });
    await audit(request, "CHANGE_PASSWORD", "User", "Password changed", String(user.id));
    response.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

app.get("/api/dashboard", requireAuth(), async (request: AuthRequest, response, next) => {
  try {
    if (isCustomer(request)) {
      const customer = await prisma.customer.findUnique({
        where: { email: request.user!.email },
        include: {
          extinguishers: true,
          maintenance: true,
          notifications: { orderBy: { createdAt: "desc" }, take: 8, include: { customer: true, extinguisher: true } },
        },
      });

      if (!customer) {
        response.json({
          linkedCustomer: false,
          totals: { totalCustomers: 0, totalExtinguishers: 0, activeExtinguishers: 0, expiredExtinguishers: 0, expiringSoon: 0, maintenanceDue: 0 },
          byStatus: [],
          recentNotifications: [],
        });
        return;
      }

      const byStatus = Object.entries(
        customer.extinguishers.reduce<Record<string, number>>((acc, extinguisher) => {
          acc[extinguisher.status] = (acc[extinguisher.status] ?? 0) + 1;
          return acc;
        }, {}),
      ).map(([status, count]) => ({ status, _count: count }));

      response.json({
        linkedCustomer: true,
        totals: {
          totalCustomers: 1,
          totalExtinguishers: customer.extinguishers.length,
          activeExtinguishers: customer.extinguishers.filter((item) => item.status === ExtinguisherStatus.ACTIVE).length,
          expiredExtinguishers: customer.extinguishers.filter((item) => item.status === ExtinguisherStatus.EXPIRED).length,
          expiringSoon: customer.extinguishers.filter((item) => item.status === ExtinguisherStatus.EXPIRING_SOON || item.status === ExtinguisherStatus.CRITICAL).length,
          maintenanceDue: customer.maintenance.filter((item) => item.status === MaintenanceStatus.SCHEDULED || item.status === MaintenanceStatus.IN_PROGRESS).length,
        },
        byStatus,
        recentNotifications: customer.notifications,
      });
      return;
    }

    const [totalCustomers, totalExtinguishers, activeExtinguishers, expiredExtinguishers, expiringSoon, maintenanceDue, recentNotifications] =
      await Promise.all([
        prisma.customer.count(),
        prisma.extinguisher.count(),
        prisma.extinguisher.count({ where: { status: ExtinguisherStatus.ACTIVE } }),
        prisma.extinguisher.count({ where: { status: ExtinguisherStatus.EXPIRED } }),
        prisma.extinguisher.count({ where: { status: { in: [ExtinguisherStatus.EXPIRING_SOON, ExtinguisherStatus.CRITICAL] } } }),
        prisma.maintenanceRecord.count({ where: { status: { in: [MaintenanceStatus.SCHEDULED, MaintenanceStatus.IN_PROGRESS] } } }),
        prisma.notification.findMany({ orderBy: { createdAt: "desc" }, take: 8, include: { customer: true, extinguisher: true } }),
      ]);

    const byStatus = await prisma.extinguisher.groupBy({ by: ["status"], _count: true });
    response.json({
      totals: { totalCustomers, totalExtinguishers, activeExtinguishers, expiredExtinguishers, expiringSoon, maintenanceDue },
      byStatus,
      recentNotifications,
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/customers", requireAuth(), async (request, response, next) => {
  try {
    const q = String(request.query.q ?? "");
    const ownerWhere = customerOwnerWhere(request as AuthRequest);
    const customers = await prisma.customer.findMany({
      where: {
        ...ownerWhere,
        ...(q
          ? {
            OR: [
              { companyName: { contains: q, mode: "insensitive" } },
              { contactName: { contains: q, mode: "insensitive" } },
              { email: { contains: q, mode: "insensitive" } },
            ],
          }
          : {}),
      },
      include: { _count: { select: { extinguishers: true, maintenance: true, notifications: true } } },
      orderBy: { createdAt: "desc" },
    });
    response.json({ customers });
  } catch (error) {
    next(error);
  }
});

app.post("/api/customers", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const customer = await prisma.customer.create({ data: validate(customerSchema, request.body) });
    await audit(request, "CREATE", "Customer", `Created customer ${customer.companyName}`, String(customer.id));
    response.status(201).json({ customer });
  } catch (error) {
    next(error);
  }
});

app.get("/api/customers/:id", requireAuth(), async (request, response, next) => {
  try {
    await ensureCustomerAccess(request as AuthRequest, parseId(request));
    const customer = await prisma.customer.findUnique({
      where: { id: parseId(request) },
      include: { extinguishers: true, maintenance: true, notifications: { orderBy: { createdAt: "desc" } } },
    });
    if (!customer) response.status(404).json({ error: "Customer not found" });
    else response.json({ customer });
  } catch (error) {
    next(error);
  }
});

app.put("/api/customers/:id", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const customer = await prisma.customer.update({ where: { id: parseId(request) }, data: validate(customerSchema.partial(), request.body) });
    await audit(request, "UPDATE", "Customer", `Updated customer ${customer.companyName}`, String(customer.id));
    response.json({ customer });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/customers/:id", requireAuth([Role.SUPER_ADMIN]), async (request: AuthRequest, response, next) => {
  try {
    const id = parseId(request);
    await prisma.customer.delete({ where: { id } });
    await audit(request, "DELETE", "Customer", "Deleted customer", String(id));
    response.status(204).send();
  } catch (error) {
    next(error);
  }
});

app.get("/api/extinguishers", requireAuth(), async (request, response, next) => {
  try {
    const q = String(request.query.q ?? "");
    const status = request.query.status ? String(request.query.status) as ExtinguisherStatus : undefined;
    const ownerWhere = extinguisherOwnerWhere(request as AuthRequest);
    const extinguishers = await prisma.extinguisher.findMany({
      where: {
        ...ownerWhere,
        ...(status ? { status } : {}),
        ...(q
          ? {
              OR: [
                { serialNumber: { contains: q, mode: "insensitive" } },
                { type: { contains: q, mode: "insensitive" } },
                { location: { contains: q, mode: "insensitive" } },
                { customer: { companyName: { contains: q, mode: "insensitive" } } },
              ],
            }
          : {}),
      },
      include: { customer: true, maintenance: { orderBy: { scheduledAt: "desc" }, take: 3 } },
      orderBy: { expiryDate: "asc" },
    });
    response.json({ extinguishers });
  } catch (error) {
    next(error);
  }
});

app.post("/api/extinguishers", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const data = validate(extinguisherSchema, request.body);
    const status = statusForExtinguisher(data.expiryDate, data.nextMaintenanceAt);
    const extinguisher = await prisma.extinguisher.create({ data: { ...data, status } });
    const qrCode = await QRCode.toDataURL(`${frontendOrigin}/extinguishers/${extinguisher.id}`);
    const updated = await prisma.extinguisher.update({ where: { id: extinguisher.id }, data: { qrCode }, include: { customer: true } });
    await audit(request, "CREATE", "Extinguisher", `Registered extinguisher ${updated.serialNumber}`, String(updated.id));
    response.status(201).json({ extinguisher: updated });
  } catch (error) {
    next(error);
  }
});

app.get("/api/extinguishers/:id", requireAuth(), async (request, response, next) => {
  try {
    const extinguisher = await prisma.extinguisher.findUnique({
      where: { id: parseId(request) },
      include: { customer: true, maintenance: true, notifications: { orderBy: { createdAt: "desc" } } },
    });
    if (!extinguisher) {
      response.status(404).json({ error: "Extinguisher not found" });
    } else if (isCustomer(request as AuthRequest) && extinguisher.customer.email !== (request as AuthRequest).user!.email) {
      response.status(403).json({ error: "You can only access your own extinguishers" });
    } else {
      response.json({ extinguisher });
    }
  } catch (error) {
    next(error);
  }
});

app.get("/api/extinguishers/:id/qr", requireAuth(), async (request, response, next) => {
  try {
    const extinguisher = await prisma.extinguisher.findUniqueOrThrow({ where: { id: parseId(request) }, include: { customer: true } });
    if (isCustomer(request as AuthRequest) && extinguisher.customer.email !== (request as AuthRequest).user!.email) {
      response.status(403).json({ error: "You can only access your own QR codes" });
      return;
    }
    response.json({ qrCode: extinguisher.qrCode ?? (await QRCode.toDataURL(`${frontendOrigin}/extinguishers/${extinguisher.id}`)) });
  } catch (error) {
    next(error);
  }
});

app.put("/api/extinguishers/:id", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const id = parseId(request);
    const data = validate(extinguisherSchema.partial(), request.body);
    const existing = await prisma.extinguisher.findUniqueOrThrow({ where: { id } });
    const status = data.expiryDate || data.nextMaintenanceAt
      ? statusForExtinguisher(data.expiryDate ?? existing.expiryDate, data.nextMaintenanceAt ?? existing.nextMaintenanceAt)
      : undefined;
    const extinguisher = await prisma.extinguisher.update({ where: { id }, data: { ...data, status }, include: { customer: true } });
    await audit(request, "UPDATE", "Extinguisher", `Updated extinguisher ${extinguisher.serialNumber}`, String(extinguisher.id));
    response.json({ extinguisher });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/extinguishers/:id", requireAuth([Role.SUPER_ADMIN]), async (request: AuthRequest, response, next) => {
  try {
    const id = parseId(request);
    await prisma.extinguisher.delete({ where: { id } });
    await audit(request, "DELETE", "Extinguisher", "Deleted extinguisher", String(id));
    response.status(204).send();
  } catch (error) {
    next(error);
  }
});

app.post("/api/maintenance", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const data = validate(maintenanceSchema, request.body);
    const maintenance = await prisma.maintenanceRecord.create({ data: { ...data, cost: data.cost ? new Prisma.Decimal(data.cost) : undefined } });
    await createNotification({
      type: NotificationType.MAINTENANCE,
      title: "Maintenance scheduled",
      message: `Maintenance scheduled for ${data.scheduledAt.toDateString()}.`,
      customerId: data.customerId,
      extinguisherId: data.extinguisherId,
    });
    await audit(request, "CREATE", "MaintenanceRecord", "Scheduled maintenance", String(maintenance.id));
    response.status(201).json({ maintenance });
  } catch (error) {
    next(error);
  }
});

app.get("/api/maintenance", requireAuth(), async (request: AuthRequest, response, next) => {
  try {
    const maintenance = await prisma.maintenanceRecord.findMany({
      where: isCustomer(request) ? { customer: { email: request.user!.email } } : undefined,
      include: { customer: true, extinguisher: true },
      orderBy: { scheduledAt: "asc" },
    });
    response.json({ maintenance });
  } catch (error) {
    next(error);
  }
});

app.put("/api/maintenance/:id", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const data = validate(maintenanceSchema.partial(), request.body);
    const maintenance = await prisma.maintenanceRecord.update({
      where: { id: parseId(request) },
      data: { ...data, cost: data.cost ? new Prisma.Decimal(data.cost) : undefined },
    });
    await audit(request, "UPDATE", "MaintenanceRecord", "Updated maintenance", String(maintenance.id));
    response.json({ maintenance });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/maintenance/:id", requireAuth([Role.SUPER_ADMIN]), async (request: AuthRequest, response, next) => {
  try {
    const id = parseId(request);
    await prisma.maintenanceRecord.delete({ where: { id } });
    await audit(request, "DELETE", "MaintenanceRecord", "Deleted maintenance", String(id));
    response.status(204).send();
  } catch (error) {
    next(error);
  }
});

app.get("/api/notifications", requireAuth(), async (request: AuthRequest, response, next) => {
  try {
    const notifications = await prisma.notification.findMany({
      where: isCustomer(request) ? { customer: { email: request.user!.email } } : undefined,
      include: { customer: true, extinguisher: true },
      orderBy: { createdAt: "desc" },
    });
    response.json({ notifications });
  } catch (error) {
    next(error);
  }
});

app.post("/api/notifications/send-email", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const data = validate(sendEmailNotificationSchema, request.body);
    const notification = await createNotification({
      type: data.type ?? NotificationType.SYSTEM,
      channel: NotificationChannel.EMAIL,
      title: data.title,
      message: data.message,
      customerId: data.customerId,
      extinguisherId: data.extinguisherId,
      userId: request.user!.id,
    });

    await audit(request, "SEND_EMAIL", "Notification", `Sent email notification: ${data.title}`, String(notification.id));
    response.status(201).json({ notification });
  } catch (error) {
    next(error);
  }
});

app.patch("/api/notifications/:id/read", requireAuth(), async (request: AuthRequest, response, next) => {
  try {
    if (isCustomer(request)) {
      const existing = await prisma.notification.findUnique({ where: { id: parseId(request) }, include: { customer: true } });
      if (!existing || existing.customer?.email !== request.user!.email) {
        response.status(403).json({ error: "You can only update your own notifications" });
        return;
      }
    }
    const notification = await prisma.notification.update({ where: { id: parseId(request) }, data: { isRead: true } });
    await audit(request, "MARK_READ", "Notification", "Marked notification as read", String(notification.id));
    response.json({ notification });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/notifications/:id", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const id = parseId(request);
    await prisma.notification.delete({ where: { id } });
    await audit(request, "DELETE", "Notification", "Deleted notification", String(id));
    response.status(204).send();
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/customers", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const customers = await prisma.customer.findMany({ include: { _count: { select: { extinguishers: true, maintenance: true } } } });
    await audit(request, "REPORT", "Customer", "Generated customer report");
    reportResponse(request, response, customers.map((customer) => ({
      id: customer.id,
      companyName: customer.companyName,
      contactName: customer.contactName,
      email: customer.email,
      complianceStatus: customer.complianceStatus,
      extinguishers: customer._count.extinguishers,
      maintenanceRecords: customer._count.maintenance,
    })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/active-extinguishers", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request, response, next) => {
  try {
    const rows = await prisma.extinguisher.findMany({ where: { status: ExtinguisherStatus.ACTIVE }, include: { customer: true } });
    reportResponse(request, response, rows.map((item) => ({ serialNumber: item.serialNumber, type: item.type, location: item.location, customer: item.customer.companyName, expiryDate: item.expiryDate })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/expired-extinguishers", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request, response, next) => {
  try {
    const rows = await prisma.extinguisher.findMany({ where: { status: ExtinguisherStatus.EXPIRED }, include: { customer: true } });
    reportResponse(request, response, rows.map((item) => ({ serialNumber: item.serialNumber, type: item.type, location: item.location, customer: item.customer.companyName, expiryDate: item.expiryDate })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/expiring-soon", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request, response, next) => {
  try {
    const rows = await prisma.extinguisher.findMany({ where: { status: { in: [ExtinguisherStatus.EXPIRING_SOON, ExtinguisherStatus.CRITICAL] } }, include: { customer: true } });
    reportResponse(request, response, rows.map((item) => ({ serialNumber: item.serialNumber, status: item.status, customer: item.customer.companyName, daysUntilExpiry: daysUntil(item.expiryDate) })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/maintenance", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request, response, next) => {
  try {
    const rows = await prisma.maintenanceRecord.findMany({ include: { customer: true, extinguisher: true } });
    reportResponse(request, response, rows.map((item) => ({ id: item.id, customer: item.customer.companyName, serialNumber: item.extinguisher.serialNumber, scheduledAt: item.scheduledAt, status: item.status, technician: item.technician })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/notifications", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request, response, next) => {
  try {
    const rows = await prisma.notification.findMany({ include: { customer: true, extinguisher: true } });
    reportResponse(request, response, rows.map((item) => ({ id: item.id, type: item.type, channel: item.channel, title: item.title, customer: item.customer?.companyName, isRead: item.isRead, createdAt: item.createdAt })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/reports/compliance", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request, response, next) => {
  try {
    const rows = await prisma.customer.findMany({ include: { extinguishers: true } });
    reportResponse(request, response, rows.map((customer) => ({
      companyName: customer.companyName,
      complianceStatus: customer.complianceStatus,
      expired: customer.extinguishers.filter((item) => item.status === ExtinguisherStatus.EXPIRED).length,
      critical: customer.extinguishers.filter((item) => item.status === ExtinguisherStatus.CRITICAL).length,
      total: customer.extinguishers.length,
    })));
  } catch (error) {
    next(error);
  }
});

app.get("/api/search", requireAuth(), async (request, response, next) => {
  try {
    const q = String(request.query.q ?? "");
    const authRequest = request as AuthRequest;
    const [customers, extinguishers] = await Promise.all([
      prisma.customer.findMany({
        where: {
          ...customerOwnerWhere(authRequest),
          ...(q ? { OR: [{ companyName: { contains: q, mode: "insensitive" } }, { email: { contains: q, mode: "insensitive" } }] } : {}),
        },
        take: 10,
      }),
      prisma.extinguisher.findMany({
        where: {
          ...extinguisherOwnerWhere(authRequest),
          ...(q ? { OR: [{ serialNumber: { contains: q, mode: "insensitive" } }, { type: { contains: q, mode: "insensitive" } }] } : {}),
        },
        include: { customer: true },
        take: 10,
      }),
    ]);
    response.json({ customers, extinguishers });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/users", requireAuth([Role.SUPER_ADMIN]), async (_request, response, next) => {
  try {
    const users = await prisma.user.findMany({ select: { id: true, name: true, email: true, role: true, isActive: true, lastLoginAt: true, createdAt: true } });
    response.json({ users });
  } catch (error) {
    next(error);
  }
});

app.patch("/api/admin/users/:id", requireAuth([Role.SUPER_ADMIN]), async (request: AuthRequest, response, next) => {
  try {
    const data = validate(z.object({ role: z.nativeEnum(Role).optional(), isActive: z.boolean().optional() }), request.body);
    const user = await prisma.user.update({ where: { id: parseId(request) }, data, select: { id: true, name: true, email: true, role: true, isActive: true } });
    await audit(request, "UPDATE", "User", `Updated user ${user.email}`, String(user.id));
    response.json({ user });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/notification-rules", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (_request, response, next) => {
  try {
    response.json({ rules: await prisma.notificationRule.findMany({ orderBy: { daysBeforeExpiry: "asc" } }) });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/notification-rules", requireAuth([Role.SUPER_ADMIN]), async (request: AuthRequest, response, next) => {
  try {
    const rule = await prisma.notificationRule.create({ data: validate(notificationRuleSchema, request.body) });
    await audit(request, "CREATE", "NotificationRule", `Created rule ${rule.name}`, String(rule.id));
    response.status(201).json({ rule });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/settings", requireAuth([Role.SUPER_ADMIN]), async (_request, response, next) => {
  try {
    response.json({ settings: await prisma.appSetting.findMany({ orderBy: { key: "asc" } }) });
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/settings/:key", requireAuth([Role.SUPER_ADMIN]), async (request: AuthRequest, response, next) => {
  try {
    const { value } = validate(z.object({ value: z.string() }), request.body);
    const key = String(request.params.key);
    const setting = await prisma.appSetting.upsert({
      where: { key },
      update: { value },
      create: { key, value },
    });
    await audit(request, "UPSERT", "AppSetting", `Updated setting ${setting.key}`, String(setting.id));
    response.json({ setting });
  } catch (error) {
    next(error);
  }
});

app.get("/api/audit-logs", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (_request, response, next) => {
  try {
    const logs = await prisma.auditLog.findMany({ include: { user: { select: { name: true, email: true, role: true } } }, orderBy: { createdAt: "desc" }, take: 200 });
    response.json({ logs });
  } catch (error) {
    next(error);
  }
});

app.post("/api/jobs/refresh-expiry-status", requireAuth([Role.SUPER_ADMIN, Role.STAFF]), async (request: AuthRequest, response, next) => {
  try {
    const updated = await refreshExtinguisherStatuses();
    await audit(request, "JOB", "Extinguisher", `Manually refreshed ${updated} extinguisher statuses`);
    response.json({ updated });
  } catch (error) {
    next(error);
  }
});

app.use((error: unknown, _request: Request, response: Response, _next: NextFunction) => {
  logger.error("Request failed", { error });

  if (error instanceof z.ZodError) {
    response.status(400).json({ error: "Validation failed", details: error.flatten() });
    return;
  }

  if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
    response.status(409).json({ error: "A record with this unique value already exists" });
    return;
  }

  const statusCode = typeof error === "object" && error && "statusCode" in error ? Number(error.statusCode) : 500;
  response.status(statusCode).json({ error: statusCode === 500 ? "Internal server error" : (error as Error).message });
});

app.listen(port, () => {
  logger.info(`FireGuard Pro API listening on http://localhost:${port}`);
});
