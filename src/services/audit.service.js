import { AuditLog } from '../models/index.js';
import { logger } from '../config/logger.js';

/**
 * Registra eventos de seguridad en base de datos y logs estructurados
 */
export async function recordAudit({
  userId = null,
  action,
  details = null,
  req = null,
  status = 'SUCCESS'
}) {
  try {
    const ipAddress = req
      ? (req.headers['x-forwarded-for'] || req.socket?.remoteAddress || req.ip || '').toString()
      : null;
    const userAgent = req ? req.headers['user-agent'] : null;

    const detailsStr = typeof details === 'object' ? JSON.stringify(details) : details;

    await AuditLog.create({
      userId,
      action,
      details: detailsStr,
      ipAddress,
      userAgent: userAgent ? userAgent.substring(0, 255) : null,
      status
    });

    logger.info({ userId, action, status, ipAddress }, `Audit Event: ${action}`);
  } catch (err) {
    logger.error({ err }, 'Error al persistir evento de auditoría');
  }
}
