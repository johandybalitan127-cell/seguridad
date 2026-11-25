import { User, AuditLog, Note } from '../models/index.js';
import { recordAudit } from '../services/audit.service.js';

/**
 * Obtener lista de usuarios (Panel de Administración)
 */
export async function getAllUsers(req, res, next) {
  try {
    const users = await User.findAll({
      attributes: ['id', 'name', 'email', 'role', 'createdAt', 'updatedAt'],
      order: [['createdAt', 'DESC']]
    });

    await recordAudit({
      userId: req.session.userId,
      action: 'ADMIN_VIEWED_USERS_LIST',
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      results: users.length,
      data: {
        users
      }
    });
  } catch (err) {
    next(err);
  }
}

/**
 * Obtener bitácora de eventos de seguridad (Panel de Administración)
 */
export async function getAuditLogs(req, res, next) {
  try {
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));
    const offset = (page - 1) * limit;

    const { count, rows } = await AuditLog.findAndCountAll({
      order: [['createdAt', 'DESC']],
      limit,
      offset,
      include: [
        {
          model: User,
          as: 'user',
          attributes: ['id', 'name', 'email']
        }
      ]
    });

    await recordAudit({
      userId: req.session.userId,
      action: 'ADMIN_VIEWED_AUDIT_LOGS',
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      totalRecords: count,
      totalPages: Math.ceil(count / limit),
      currentPage: page,
      data: {
        logs: rows
      }
    });
  } catch (err) {
    next(err);
  }
}

/**
 * Cambiar rol de un usuario (promover/degradar)
 */
export async function updateUserRole(req, res, next) {
  try {
    const { id } = req.params;
    const { role } = req.body;

    if (!['user', 'admin'].includes(role)) {
      return res.status(400).json({ status: 'fail', message: 'Rol inválido. Debe ser user o admin' });
    }

    const user = await User.findByPk(id);
    if (!user) {
      return res.status(404).json({ status: 'fail', message: 'Usuario no encontrado' });
    }

    user.role = role;
    await user.save();

    await recordAudit({
      userId: req.session.userId,
      action: 'ADMIN_CHANGED_USER_ROLE',
      details: { targetUserId: user.id, newRole: role },
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      message: `Rol de usuario actualizado a ${role}`,
      data: {
        user: user.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}
