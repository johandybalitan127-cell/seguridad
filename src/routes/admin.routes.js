import { Router } from 'express';
import { getAllUsers, getAuditLogs, updateUserRole } from '../controllers/admin.controller.js';
import { requireAuth, requireAdmin } from '../middlewares/auth.middleware.js';

const router = Router();

// Panel administrativo protegido por sesión y rol estricto
router.use(requireAuth, requireAdmin);

router.get('/users', getAllUsers);
router.get('/audit-logs', getAuditLogs);
router.patch('/users/:id/role', updateUserRole);

export default router;
