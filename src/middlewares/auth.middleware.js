import { recordAudit } from '../services/audit.service.js';

/**
 * Middleware para exigir sesión autenticada
 */
export function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({
      status: 'error',
      message: 'No autenticado. Por favor inicie sesión.'
    });
  }
  next();
}

/**
 * Middleware para exigir rol de administrador (RBAC)
 */
export function requireAdmin(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({
      status: 'error',
      message: 'No autenticado.'
    });
  }

  if (req.session.role !== 'admin') {
    // Registrar intento sospechoso de elevación de privilegios en auditoría
    recordAudit({
      userId: req.session.userId,
      action: 'UNAUTHORIZED_ADMIN_ACCESS_ATTEMPT',
      details: `Intento de acceso denegado a ${req.originalUrl}`,
      req,
      status: 'WARNING'
    });

    return res.status(403).json({
      status: 'error',
      message: 'Acceso denegado: Se requieren privilegios de administrador.'
    });
  }

  next();
}
