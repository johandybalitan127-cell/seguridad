import crypto from 'node:crypto';
import { User, PasswordResetToken } from '../models/index.js';
import { hashPassword, verifyPassword, encryptAESGCM, generateSecureToken, hashToken } from '../services/crypto.service.js';
import { recordAudit } from '../services/audit.service.js';
import { env } from '../config/env.js';

export async function register(req, res, next) {
  try {
    const { name, email, password, sensitiveProfileData } = req.body;

    const existingUser = await User.findOne({ where: { email } });
    if (existingUser) {
      await recordAudit({
        action: 'REGISTER_FAILED_EMAIL_EXISTS',
        details: { email },
        req,
        status: 'WARNING'
      });
      return res.status(409).json({
        status: 'fail',
        message: 'El correo electrónico ya se encuentra registrado.'
      });
    }

    // Hasheo seguro con Argon2id
    const passwordHash = await hashPassword(password);

    // Creamos usuario
    const user = await User.create({
      name,
      email,
      passwordHash,
      role: 'user'
    });

    // Si viene dato sensible, lo ciframos con AES-256-GCM usando el user.id como AAD
    if (sensitiveProfileData) {
      user.encryptedSensitiveProfileData = encryptAESGCM(sensitiveProfileData, user.id);
      await user.save();
    }

    await recordAudit({
      userId: user.id,
      action: 'USER_REGISTER_SUCCESS',
      details: { email: user.email },
      req,
      status: 'SUCCESS'
    });

    return res.status(201).json({
      status: 'success',
      message: 'Usuario registrado exitosamente',
      data: {
        user: user.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}

export async function login(req, res, next) {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ where: { email } });

    // Mitigación contra ataques de temporización (timing attacks): siempre ejecutamos verificación
    const dummyHash = '$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQ$abcdefghijklmnopqrstuvwxyz012345';
    const isValid = user ? await verifyPassword(user.passwordHash, password) : await verifyPassword(dummyHash, password);

    if (!user || !isValid) {
      await recordAudit({
        userId: user ? user.id : null,
        action: 'LOGIN_FAILED',
        details: { email },
        req,
        status: 'FAILURE'
      });
      return res.status(401).json({
        status: 'fail',
        message: 'Credenciales inválidas.'
      });
    }

    // Regeneración de sesión para mitigar Session Fixation
    req.session.regenerate(async (err) => {
      if (err) return next(err);

      req.session.userId = user.id;
      req.session.role = user.role;
      req.session.email = user.email;

      await recordAudit({
        userId: user.id,
        action: 'LOGIN_SUCCESS',
        req,
        status: 'SUCCESS'
      });

      return res.status(200).json({
        status: 'success',
        message: 'Inicio de sesión exitoso',
        data: {
          user: user.toSafeJSON()
        }
      });
    });
  } catch (err) {
    next(err);
  }
}

export async function logout(req, res, next) {
  try {
    const userId = req.session?.userId;

    if (userId) {
      await recordAudit({
        userId,
        action: 'LOGOUT_SUCCESS',
        req,
        status: 'SUCCESS'
      });
    }

    req.session.destroy((err) => {
      if (err) return next(err);
      res.clearCookie('connect.sid');
      return res.status(200).json({
        status: 'success',
        message: 'Sesión finalizada exitosamente.'
      });
    });
  } catch (err) {
    next(err);
  }
}

export async function forgotPassword(req, res, next) {
  try {
    const { email } = req.body;
    const user = await User.findOne({ where: { email } });

    // OWASP A01 / A04: Siempre responder genérico para prevenir enumeración de usuarios
    const genericResponse = {
      status: 'success',
      message: 'Si el correo existe en nuestro sistema, recibirá las instrucciones para restablecer su contraseña.'
    };

    if (!user) {
      await recordAudit({
        action: 'PASSWORD_RESET_REQUEST_UNKNOWN_EMAIL',
        details: { email },
        req,
        status: 'WARNING'
      });
      return res.status(200).json(genericResponse);
    }

    // Generamos token criptográfico de un solo uso
    const rawToken = generateSecureToken(32);
    const tokenHash = hashToken(rawToken);
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000); // 15 minutos

    // Invalidar tokens previos no utilizados para este usuario
    await PasswordResetToken.update(
      { used: true },
      { where: { userId: user.id, used: false } }
    );

    await PasswordResetToken.create({
      userId: user.id,
      tokenHash,
      expiresAt,
      used: false
    });

    await recordAudit({
      userId: user.id,
      action: 'PASSWORD_RESET_TOKEN_GENERATED',
      req,
      status: 'SUCCESS'
    });

    // En ambiente de laboratorio/dev devolvemos el resetToken en la respuesta para facilitar la prueba
    return res.status(200).json({
      ...genericResponse,
      ...(env.NODE_ENV !== 'production' && {
        devNote: 'Token devuelto solo para pruebas en entorno de laboratorio',
        resetToken: rawToken,
        resetUrl: `${env.APP_URL}/api/auth/reset-password?token=${rawToken}`
      })
    });
  } catch (err) {
    next(err);
  }
}

export async function resetPassword(req, res, next) {
  try {
    const { token, newPassword } = req.body;
    const tokenHash = hashToken(token);

    const resetRecord = await PasswordResetToken.findOne({
      where: {
        tokenHash,
        used: false
      }
    });

    if (!resetRecord || new Date() > new Date(resetRecord.expiresAt)) {
      await recordAudit({
        action: 'PASSWORD_RESET_FAILED_INVALID_OR_EXPIRED',
        req,
        status: 'FAILURE'
      });
      return res.status(400).json({
        status: 'fail',
        message: 'El token de recuperación es inválido o ha expirado.'
      });
    }

    const user = await User.findByPk(resetRecord.userId);
    if (!user) {
      return res.status(404).json({ status: 'fail', message: 'Usuario no encontrado.' });
    }

    // Actualizar contraseña
    user.passwordHash = await hashPassword(newPassword);
    await user.save();

    // Marcar token como consumido (single-use)
    resetRecord.used = true;
    await resetRecord.save();

    await recordAudit({
      userId: user.id,
      action: 'PASSWORD_RESET_SUCCESS',
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      message: 'Contraseña actualizada exitosamente. Ya puede iniciar sesión con su nueva contraseña.'
    });
  } catch (err) {
    next(err);
  }
}
