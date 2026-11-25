import { Note } from '../models/index.js';
import { encryptAESGCM } from '../services/crypto.service.js';
import { recordAudit } from '../services/audit.service.js';

/**
 * Obtiene todas las notas pertenecientes al usuario autenticado
 * Mitigación OWASP A01 (Broken Access Control / IDOR):
 * Siempre se filtra por req.session.userId
 */
export async function getNotes(req, res, next) {
  try {
    const userId = req.session.userId;
    const notes = await Note.findAll({
      where: { userId },
      order: [['createdAt', 'DESC']]
    });

    return res.status(200).json({
      status: 'success',
      results: notes.length,
      data: {
        notes: notes.map((note) => note.toSafeJSON())
      }
    });
  } catch (err) {
    next(err);
  }
}

export async function getNoteById(req, res, next) {
  try {
    const userId = req.session.userId;
    const { id } = req.params;

    const note = await Note.findOne({
      where: { id, userId }
    });

    if (!note) {
      return res.status(404).json({
        status: 'fail',
        message: 'Nota no encontrada o no tiene permisos para acceder a ella.'
      });
    }

    return res.status(200).json({
      status: 'success',
      data: {
        note: note.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}

export async function createNote(req, res, next) {
  try {
    const userId = req.session.userId;
    const { title, content } = req.body;

    // Cifrar el contenido con AES-256-GCM ligando el userId como Additional Authenticated Data (AAD)
    const encryptedContent = encryptAESGCM(content, userId);

    const note = await Note.create({
      title,
      encryptedContent,
      userId
    });

    await recordAudit({
      userId,
      action: 'NOTE_CREATED',
      details: { noteId: note.id, title: note.title },
      req,
      status: 'SUCCESS'
    });

    return res.status(201).json({
      status: 'success',
      message: 'Nota privada creada y cifrada con éxito',
      data: {
        note: note.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}

export async function updateNote(req, res, next) {
  try {
    const userId = req.session.userId;
    const { id } = req.params;
    const { title, content } = req.body;

    const note = await Note.findOne({
      where: { id, userId }
    });

    if (!note) {
      return res.status(404).json({
        status: 'fail',
        message: 'Nota no encontrada o no tiene permisos para editarla.'
      });
    }

    if (title) note.title = title;
    if (content) {
      note.encryptedContent = encryptAESGCM(content, userId);
    }

    await note.save();

    await recordAudit({
      userId,
      action: 'NOTE_UPDATED',
      details: { noteId: note.id },
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      message: 'Nota actualizada exitosamente',
      data: {
        note: note.toSafeJSON()
      }
    });
  } catch (err) {
    next(err);
  }
}

export async function deleteNote(req, res, next) {
  try {
    const userId = req.session.userId;
    const { id } = req.params;

    const note = await Note.findOne({
      where: { id, userId }
    });

    if (!note) {
      return res.status(404).json({
        status: 'fail',
        message: 'Nota no encontrada o no tiene permisos para eliminarla.'
      });
    }

    await note.destroy();

    await recordAudit({
      userId,
      action: 'NOTE_DELETED',
      details: { noteId: id },
      req,
      status: 'SUCCESS'
    });

    return res.status(200).json({
      status: 'success',
      message: 'Nota eliminada exitosamente'
    });
  } catch (err) {
    next(err);
  }
}
