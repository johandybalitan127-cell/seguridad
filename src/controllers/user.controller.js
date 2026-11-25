import { User } from '../models/index.js';
import { encryptAESGCM } from '../services/crypto.service.js';
import { recordAudit } from '../services/audit.service.js';

export async function getProfile(req, res, next) {
  try {
    const user = await User.findByPk(req.session.userId);
    if (!user) {
      return res.status(404).json({ status: 'fail', message: 'Usuario no encontrado' });
    }

    return res.status(200).json({
      status: 'success',
      data: {
        user: user.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}

export async function updateProfile(req, res, next) {
  try {
    const { name, sensitiveProfileData } = req.body;
    const user = await User.findByPk(req.session.userId);

    if (!user) {
      return res.status(404).json({ status: 'fail', message: 'Usuario no encontrado' });
    }

    if (name) {
      user.name = name;
    }

    if (sensitiveProfileData !== undefined) {
      // Cifrado con AES-256-GCM ligando criptográficamente el userId
      user.encryptedSensitiveProfileData = encryptAESGCM(sensitiveProfileData, user.id);
    }

    await user.save();

    await recordAudit({
      userId: user.id,
      action: 'PROFILE_UPDATED',
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      message: 'Perfil actualizado con éxito',
      data: {
        user: user.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}
